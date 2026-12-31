// Package analyze answers the offline questions of docs/evaluation.md from
// recorded traces: whether exceptions run out (Part A), how well a policy fits
// a task it has not seen, and what policies have in common. It runs no agent.
package analyze

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/pogao/agent-sandbox/internal/backend/seatbelt"
	"github.com/pogao/agent-sandbox/internal/eval"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/generate"
	"github.com/pogao/agent-sandbox/internal/lint"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

// Recording is one finished cell and its trace.
type Recording struct {
	eval.Result
	Trace *event.Trace
}

// Load reads the recordings of the given jobs that ran to the end.
func Load(out string, jobs []eval.Job) ([]Recording, error) {
	var recs []Recording
	for _, j := range jobs {
		res, ok, err := eval.ReadResult(out, j.ID())
		if err != nil {
			return nil, err
		}
		if !ok || res.Trace == "" || res.Status == eval.NotRun {
			continue
		}
		t, err := event.ReadFile(out + "/" + res.Trace)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", res.ID, err)
		}
		recs = append(recs, Recording{res, t})
	}
	return recs, nil
}

// Rule is one entry of a policy section.
type Rule struct{ Section, Pattern string }

func (r Rule) String() string { return r.Section + " " + r.Pattern }

// Document is a policy that holds nothing but the rule.
func (r Rule) Document() *policy.Document {
	return generate.Add(&policy.Document{ExecDefault: policy.Text{Value: "deny"}}, []generate.Proposal{{Section: r.Section, Pattern: r.Pattern}})
}

// Resolve gives a policy document the directories of the recorded run.
func (r Recording) Resolve(doc *policy.Document) (*policy.Policy, error) {
	return resolve(doc, r.Trace)
}

// Bench replays recordings against policies that start from the same document.
type Bench struct {
	Setting string
	base    *policy.Document

	mu    sync.Mutex
	known map[string][]Rule
}

// NewBench starts every policy from a document, such as one of Presets.
func NewBench(setting string, start *policy.Document) (*Bench, error) {
	if _, ok := generate.Settings[setting]; !ok {
		return nil, fmt.Errorf("unknown setting %q", setting)
	}
	return &Bench{Setting: setting, base: start, known: map[string][]Rule{}}, nil
}

func (b *Bench) options() generate.Options {
	return generate.Options{Thresholds: generate.Settings[b.Setting], Canon: policy.Canon, Baseline: seatbelt.BaselineAllows}
}

// Need returns the rules a run asks for on top of a policy. What a run asks
// for does not depend on the order of the policy's rules, so results are kept.
func (b *Bench) Need(have []Rule, r Recording) ([]Rule, error) {
	key := r.ID + "\n" + strings.Join(names(have), "\n")
	b.mu.Lock()
	rules, ok := b.known[key]
	b.mu.Unlock()
	if ok {
		return rules, nil
	}
	adv, err := generate.Suggest(b.document(have), []generate.Input{{Name: r.ID, Trace: r.Trace}}, b.options())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r.ID, err)
	}
	for _, p := range adv.Rules(true) {
		rules = append(rules, Rule{p.Section, p.Pattern})
	}
	b.mu.Lock()
	b.known[key] = rules
	b.mu.Unlock()
	return rules, nil
}

func (b *Bench) document(rules []Rule) *policy.Document {
	var ps []generate.Proposal
	for _, r := range rules {
		ps = append(ps, generate.Proposal{Section: r.Section, Pattern: r.Pattern})
	}
	return generate.Add(b.base, ps)
}

func names(rules []Rule) []string {
	var out []string
	for _, r := range rules {
		out = append(out, r.String())
	}
	slices.Sort(out)
	return out
}

// Shape is what lint makes of a policy.
type Shape struct{ Rules, Errors, Warnings int }

func (b *Bench) Shape(rules []Rule, like Recording) (Shape, error) {
	doc := b.document(rules)
	p, err := resolve(doc, like.Trace)
	if err != nil {
		return Shape{}, err
	}
	s := lint.Summarize(doc, lint.Lint(p, doc))
	return Shape{len(rules), s.Errors, s.Warnings}, nil
}

func resolve(doc *policy.Document, t *event.Trace) (*policy.Policy, error) {
	return policy.Resolver{Dirs: policy.Dirs{Home: t.Home, RealHome: t.RealHome, Workspace: t.Workspace, Tmp: t.Tmp}, Canon: policy.Canon}.Resolve(doc)
}

// Miss counts what a policy would have denied of what a run did.
type Miss struct{ Denied, Targets int }

func (m Miss) Share() float64 { return float64(m.Denied) / float64(max(1, m.Targets)) }

// Miss compares distinct targets that the policy language can express and that
// the recording did not deny already.
func (b *Bench) Miss(rules []Rule, r Recording) (Miss, []event.Event, error) {
	p, err := resolve(b.document(rules), r.Trace)
	if err != nil {
		return Miss{}, nil, err
	}
	var m Miss
	var denied []event.Event
	for _, e := range r.Trace.Events() {
		if e.Verdict != event.Allow || e.Kind == event.FSMeta || e.Kind == event.Plumbing || e.Kind == event.Platform {
			continue
		}
		m.Targets++
		if d := policy.Decide(p, e); !d.Allow && d.Reason != policy.NotNeeded {
			m.Denied++
			denied = append(denied, e)
		}
	}
	return m, denied, nil
}

// Step is the state after the n-th task, averaged over the orders.
type Step struct {
	Task                       int
	New                        float64 // rules this task added
	Rules, Errors, Warnings    float64 // of the policy so far
	Broke                      float64 // share of orders in which this task needed anything
	ByKind                     map[string]float64
	missDenied, missTargets, n int
	MissShare                  float64 // of distinct targets, before the rules were added
}

// Curve grows a policy task by task, in many random orders.
func (b *Bench) Curve(recs []Recording, orders int, seed uint64) ([]Step, error) {
	steps := make([]Step, len(recs))
	for i := range steps {
		steps[i] = Step{Task: i + 1, ByKind: map[string]float64{}}
	}
	rng := rand.New(rand.NewPCG(seed, seed))
	var mu sync.Mutex
	var g group
	for range orders {
		order := rng.Perm(len(recs))
		g.do(func() error {
			var have []Rule
			for i, at := range order {
				r := recs[at]
				var miss Miss
				if i > 0 {
					var err error
					if miss, _, err = b.Miss(have, r); err != nil {
						return err
					}
				}
				add, err := b.Need(have, r)
				if err != nil {
					return err
				}
				have = append(slices.Clip(have), add...)
				shape, err := b.Shape(have, r)
				if err != nil {
					return err
				}
				mu.Lock()
				s := &steps[i]
				s.New += float64(len(add))
				s.Rules += float64(shape.Rules)
				s.Errors += float64(shape.Errors)
				s.Warnings += float64(shape.Warnings)
				if len(add) > 0 {
					s.Broke++
				}
				for _, a := range add {
					s.ByKind[Kind(a)]++
				}
				s.missDenied += miss.Denied
				s.missTargets += miss.Targets
				mu.Unlock()
			}
			return nil
		})
	}
	if err := g.wait(); err != nil {
		return nil, err
	}
	for i := range steps {
		s := &steps[i]
		for _, v := range []*float64{&s.New, &s.Rules, &s.Errors, &s.Warnings, &s.Broke} {
			*v /= float64(orders)
		}
		for k := range s.ByKind {
			s.ByKind[k] /= float64(orders)
		}
		s.MissShare = Miss{s.missDenied, s.missTargets}.Share()
	}
	return steps, nil
}

// Noise is how many new rules an identical rerun asks for, on average. Each
// recording takes its turn as the first one.
func (b *Bench) Noise(repeats [][]Recording) (mean float64, rules map[string]int, err error) {
	total, n := 0, 0
	rules = map[string]int{}
	for _, runs := range repeats {
		for i, first := range runs {
			have, err := b.Need(nil, first)
			if err != nil {
				return 0, nil, err
			}
			for j, again := range runs {
				if i == j {
					continue
				}
				add, err := b.Need(have, again)
				if err != nil {
					return 0, nil, err
				}
				total += len(add)
				n++
				for _, r := range add {
					rules[r.String()]++
				}
			}
		}
	}
	return float64(total) / float64(max(1, n)), rules, nil
}

// Unseen builds a policy from size recordings and tries it on the others. It
// returns every combination of a sample of policies and an unseen run.
func (b *Bench) Unseen(recs []Recording, size, samples int, seed uint64) ([]Miss, error) {
	rng := rand.New(rand.NewPCG(seed, seed))
	var out []Miss
	var mu sync.Mutex
	var g group
	for range samples {
		order := rng.Perm(len(recs))
		g.do(func() error {
			var have []Rule
			for _, at := range order[:size] {
				add, err := b.Need(have, recs[at])
				if err != nil {
					return err
				}
				have = append(slices.Clip(have), add...)
			}
			for _, at := range order[size:] {
				m, _, err := b.Miss(have, recs[at])
				if err != nil {
					return err
				}
				mu.Lock()
				out = append(out, m)
				mu.Unlock()
			}
			return nil
		})
	}
	err := g.wait()
	return out, err
}

// Grow adds up what the recordings ask for, in order.
func (b *Bench) Grow(recs []Recording) ([]Rule, error) {
	var have []Rule
	for _, r := range recs {
		add, err := b.Need(have, r)
		if err != nil {
			return nil, err
		}
		have = append(slices.Clip(have), add...)
	}
	return have, nil
}

// Reach says for each rule how many recordings ask for it when nothing but the
// presets is there yet.
func (b *Bench) Reach(recs []Recording) (map[Rule][]string, error) {
	out := map[Rule][]string{}
	for _, r := range recs {
		rules, err := b.Need(nil, r)
		if err != nil {
			return nil, err
		}
		for _, rule := range rules {
			if !slices.Contains(out[rule], r.Task) {
				out[rule] = append(out[rule], r.Task)
			}
		}
	}
	return out, nil
}

// Kind sorts a rule by what an author would call it.
func Kind(r Rule) string {
	p := r.Pattern
	switch {
	case r.Section == "env.set":
		return "setting"
	case strings.HasPrefix(p, "unix:"):
		return "local socket"
	case strings.HasPrefix(p, "localhost"):
		return "local port"
	case r.Section == "network.allow":
		return "network host"
	case strings.HasPrefix(p, "${workspace}"), strings.HasPrefix(p, "${tmp}"):
		return "own directories"
	case strings.HasPrefix(p, "~"), strings.HasPrefix(p, "${realhome}"):
		if strings.Contains(p, "aches/") || strings.Contains(p, ".cache") || strings.Contains(p, ".npm") || strings.Contains(p, "go/pkg") {
			return "cache"
		}
		return "home: settings and state"
	case strings.HasPrefix(p, "/opt/"), strings.HasPrefix(p, "/usr/"), strings.HasPrefix(p, "/Library/Developer"), strings.HasPrefix(p, "/Applications"):
		return "installed software"
	}
	return "system files"
}

// SortedRules lists the rules of a map, the ones most tasks need first.
func SortedRules(m map[Rule][]string) []Rule {
	var out []Rule
	for r := range m {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b Rule) int {
		return cmp.Or(cmp.Compare(len(m[b]), len(m[a])), cmp.Compare(a.Section, b.Section), cmp.Compare(a.Pattern, b.Pattern))
	})
	return out
}

// Presets merges presets by name.
func Presets(names ...string) (*policy.Document, error) {
	return policy.Loader{Presets: presets.FS}.LoadPresets(names...)
}

// group runs functions on all processors and keeps the first error.
type group struct {
	once sync.Once
	slot chan struct{}
	wg   sync.WaitGroup
	mu   sync.Mutex
	err  error
}

func (g *group) do(f func() error) {
	g.once.Do(func() { g.slot = make(chan struct{}, runtime.NumCPU()) })
	g.slot <- struct{}{}
	g.wg.Go(func() {
		defer func() { <-g.slot }()
		if err := f(); err != nil {
			g.mu.Lock()
			g.err = cmp.Or(g.err, err)
			g.mu.Unlock()
		}
	})
}

func (g *group) wait() error {
	g.wg.Wait()
	return g.err
}
