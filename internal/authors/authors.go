// Package authors plays two people who extend a policy while an agent works
// through a list of tasks under enforcement (docs/evaluation.md §10.4, Part B).
package authors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pogao/agent-sandbox/internal/analyze"
	"github.com/pogao/agent-sandbox/internal/backend/seatbelt"
	"github.com/pogao/agent-sandbox/internal/eval"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/generate"
	"github.com/pogao/agent-sandbox/internal/ledger"
	"github.com/pogao/agent-sandbox/internal/lint"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

// The two authors.
const (
	// AcceptAll takes every suggestion after every run, also those of a run
	// that passed. It is the worst case for how a policy grows.
	AcceptAll = "accept-all"
	// AcceptNeeded changes the policy only when a task fails, and then keeps a
	// small set of additions that makes it pass.
	AcceptNeeded = "accept-needed"
)

// Session is one author, one agent, and one project.
type Session struct {
	Runner                 *eval.Runner
	Agent, Driver, Project string
	Author                 string
	Start                  string // policy file to begin with
	Dir                    string // policies, cells, ledger, and summary
	Setting                string // how far suggestions generalize
	Record                 bool   // record a task without enforcement when a failed run gives no hint
	// Corpus holds observed runs of the same agent and project. They say how
	// many tasks need a rule.
	Corpus []analyze.Recording

	MaxRounds int // failed runs per task before the author gives up
	MaxRuns   int // runs per task that may go into finding a small set

	rules []analyze.Rule
	runs  int
}

// Step is what happened with one task.
type Step struct {
	Task   string `json:"task"`
	Passed bool   `json:"passed"`
	// Rounds is how many runs failed before the first one that passed.
	Rounds int      `json:"rounds"`
	Runs   int      `json:"runs"`
	Added  []string `json:"added,omitempty"`
	// Recorded says that a failed run gave no hint, so the author recorded the
	// task without enforcement and took the suggestions from there.
	Recorded bool `json:"recorded,omitempty"`
	// Open counts what the last run was denied without any rule deciding it.
	Open     int    `json:"open"`
	Rules    int    `json:"rules"`
	Errors   int    `json:"lint_errors"`
	Warnings int    `json:"lint_warnings"`
	Broken   int    `json:"invariants_broken"`
	Reason   string `json:"reason,omitempty"`
}

// choice is one suggestion, which an author takes or leaves as a whole.
type choice struct {
	rules  []analyze.Rule
	denied []string
	widens bool
	needed string
}

type outcome struct {
	passed   bool
	reason   string
	choices  []choice
	open     int
	recorded bool
}

// Play works through the tasks and returns one step for each.
func (s *Session) Play(ctx context.Context, tasks []string) ([]Step, error) {
	if s.Author != AcceptAll && s.Author != AcceptNeeded {
		return nil, fmt.Errorf("unknown author %q", s.Author)
	}
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return nil, err
	}
	start, err := os.ReadFile(s.Start)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(s.Dir, "start.yaml"), start, 0o644); err != nil {
		return nil, err
	}
	// The runs are found again after an interruption, the rest is rebuilt.
	os.Remove(s.ledger())
	s.Runner.Out = filepath.Join(s.Dir, "cells")

	var steps []Step
	for _, task := range tasks {
		play := s.acceptAll
		if s.Author == AcceptNeeded {
			play = s.acceptNeeded
		}
		before := s.runs
		step, err := play(ctx, task)
		if err != nil {
			return steps, fmt.Errorf("%s: %w", task, err)
		}
		step.Task, step.Runs = task, s.runs-before
		if err := s.measure(&step); err != nil {
			return steps, err
		}
		steps = append(steps, step)
		data, err := json.MarshalIndent(steps, "", "  ")
		if err != nil {
			return steps, err
		}
		if err := os.WriteFile(filepath.Join(s.Dir, "summary.json"), append(data, '\n'), 0o644); err != nil {
			return steps, err
		}
	}
	return steps, s.write("final.yaml", s.rules)
}

func (s *Session) acceptAll(ctx context.Context, task string) (step Step, err error) {
	for {
		o, err := s.run(ctx, task, s.rules)
		if err != nil {
			return step, err
		}
		step.Open, step.Reason, step.Recorded = o.open, o.reason, step.Recorded || o.recorded
		for _, c := range o.choices {
			c.needed = "not tested"
			if o.passed {
				c.needed = "no"
			}
			if err := s.accept(&step, task, c); err != nil {
				return step, err
			}
		}
		if o.passed {
			step.Passed = true
			return step, nil
		}
		step.Rounds++
		if len(o.choices) == 0 || step.Rounds >= s.MaxRounds {
			return step, nil
		}
	}
}

func (s *Session) acceptNeeded(ctx context.Context, task string) (step Step, err error) {
	var tried []choice
	for {
		o, err := s.run(ctx, task, s.with(tried))
		if err != nil {
			return step, err
		}
		step.Open, step.Reason, step.Recorded = o.open, o.reason, step.Recorded || o.recorded
		if o.passed {
			step.Passed = true
			break
		}
		step.Rounds++
		if len(o.choices) == 0 || step.Rounds >= s.MaxRounds {
			return step, nil // what did not help is not kept
		}
		tried = append(tried, o.choices...)
	}
	left := s.MaxRuns
	small, sure, err := Smallest(tried, func(c []choice) (bool, error) {
		if left == 0 {
			return false, errBudget
		}
		left--
		o, err := s.run(ctx, task, s.with(c))
		if o.passed {
			step.Open = o.open
		}
		return o.passed, err
	})
	if err != nil {
		return step, err
	}
	for _, c := range small {
		c.needed = "yes"
		if !sure {
			c.needed = "not tested"
		}
		if err := s.accept(&step, task, c); err != nil {
			return step, err
		}
	}
	return step, nil
}

var errBudget = errors.New("no runs left")

// Smallest removes items as long as the rest still passes, larger groups
// first. The full list is known to pass and the empty one to fail. sure says
// that no single item of the result can go.
func Smallest[T any](items []T, passes func([]T) (bool, error)) (out []T, sure bool, err error) {
	for parts := 2; len(items) > 1; {
		size := (len(items) + parts - 1) / parts
		smaller := false
		for i := 0; i < len(items); i += size {
			rest := slices.Concat(items[:i], items[min(i+size, len(items)):])
			ok, err := passes(rest)
			if errors.Is(err, errBudget) {
				return items, false, nil
			}
			if err != nil {
				return items, false, err
			}
			if ok {
				items, smaller = rest, true
				break
			}
		}
		switch {
		case smaller:
			parts = max(2, parts-1)
		case size == 1:
			return items, true, nil
		default:
			parts = min(2*parts, len(items))
		}
	}
	return items, true, nil
}

func (s *Session) with(choices []choice) []analyze.Rule {
	rules := slices.Clone(s.rules)
	for _, c := range choices {
		for _, r := range c.rules {
			if !slices.Contains(rules, r) {
				rules = append(rules, r)
			}
		}
	}
	return rules
}

// accept adds a choice to the policy and to the ledger.
func (s *Session) accept(step *Step, task string, c choice) error {
	warnings := func() (int, error) {
		var st Step
		err := s.measure(&st)
		return st.Errors + st.Warnings, err
	}
	before, err := warnings()
	if err != nil {
		return err
	}
	s.rules = s.with([]choice{c})
	after, err := warnings()
	if err != nil {
		return err
	}
	e := ledger.Entry{
		Date: time.Now().Format(time.DateOnly), Task: task, Round: step.Rounds + 1, Author: s.Author,
		Denied: c.denied, Where: "policy of " + s.Agent + " on " + s.Project, Needed: c.needed,
		OtherWays: "not judged",
	}
	for _, r := range c.rules {
		e.Added = append(e.Added, r.String())
	}
	step.Added = append(step.Added, e.Added...)
	if c.widens || after > before {
		e.Kind = ledger.KindWidening
	}
	if err := Judge(&e, s.Corpus); err != nil {
		return err
	}
	return ledger.Append(s.ledger(), e)
}

// Judge fills in the reach of an entry, and its kind unless it widens.
func Judge(e *ledger.Entry, corpus []analyze.Recording) error {
	e.Reach = -1
	outside := false
	for _, added := range e.Added {
		section, pattern, _ := strings.Cut(added, " ")
		outside = outside || !strings.HasPrefix(pattern, "${workspace}")
		if strings.HasPrefix(section, "env.") {
			continue // a recording does not show which variables were used
		}
		n, err := reach(analyze.Rule{Section: section, Pattern: pattern}, corpus)
		if err != nil {
			return err
		}
		e.Reach = max(e.Reach, n)
	}
	switch {
	case e.Kind == ledger.KindWidening:
	case e.Needed == "no":
		e.Kind = ledger.KindNoise
	case e.Reach == 0 || e.Reach == 1:
		e.Kind = ledger.KindOneTask
	case outside && (e.Reach < 0 || 2*e.Reach >= len(corpus)):
		e.Kind = ledger.KindPreset
	default:
		e.Kind = ledger.KindProject
	}
	return nil
}

func (s *Session) ledger() string { return filepath.Join(s.Dir, "ledger.jsonl") }

// reach counts the observed tasks that touch what a rule covers, or try to. The
// directories that lead there do not count, because every task lists some.
func reach(r analyze.Rule, corpus []analyze.Recording) (int, error) {
	n := 0
	for _, rec := range corpus {
		p, err := rec.Resolve(r.Document())
		if err != nil {
			return 0, err
		}
		if slices.ContainsFunc(rec.Trace.Events(), func(e event.Event) bool {
			d := policy.Decide(p, e)
			return d.Reason == policy.ByAllow && d.Note == ""
		}) {
			n++
		}
	}
	return n, nil
}

// run starts the agent once with the given additions to the first policy.
func (s *Session) run(ctx context.Context, task string, rules []analyze.Rule) (outcome, error) {
	var out outcome
	s.runs++
	name := fmt.Sprintf("policy-%03d.yaml", s.runs)
	if err := s.write(name, rules); err != nil {
		return out, err
	}
	c := eval.Cell{Agent: s.Agent, Driver: s.Driver, Project: s.Project, Task: task, Mode: eval.Enforce, Arm: fmt.Sprintf("n%03d", s.runs), Repeat: 1}
	if err := s.Runner.Run(ctx, []eval.Job{{Cell: c, Policy: filepath.Join(s.Dir, name)}}); err != nil {
		return out, err
	}
	res, ok, err := eval.ReadResult(s.Runner.Out, c.ID())
	if err != nil {
		return out, err
	}
	if !ok || res.Status == eval.NotRun {
		return out, fmt.Errorf("%s did not run: %s", c.ID(), res.Reason)
	}
	out.passed, out.reason = res.Status == eval.Pass, res.Reason
	t, err := event.ReadFile(filepath.Join(s.Runner.Out, res.Trace))
	if err != nil {
		return out, err
	}
	doc, err := s.load(name)
	if err != nil {
		return out, err
	}
	if out.choices, out.open, err = s.advise(doc, t); err != nil || out.passed || len(out.choices) > 0 || !s.Record {
		return out, err
	}
	for _, rec := range s.Corpus {
		if rec.Task == task {
			out.recorded = true
			out.choices, _, err = s.advise(doc, rec.Trace)
		}
	}
	return out, err
}

// advise returns the suggestions for one trace, and how many events they cover.
func (s *Session) advise(doc *policy.Document, t *event.Trace) (choices []choice, open int, err error) {
	adv, err := generate.Suggest(doc, []generate.Input{{Name: "run", Trace: t}},
		generate.Options{Thresholds: generate.Settings[s.Setting], Canon: policy.Canon, Baseline: seatbelt.BaselineAllows})
	if err != nil {
		return nil, 0, err
	}
	short := strings.NewReplacer(t.Workspace, "${workspace}", t.Tmp, "${tmp}", t.Home, "~", t.RealHome, "${realhome}")
	for _, sg := range adv.Suggestions {
		o := sg.Options[sg.General]
		c := choice{widens: len(o.Widens) > 0}
		for _, p := range o.Rules {
			c.rules = append(c.rules, analyze.Rule{Section: p.Section, Pattern: p.Pattern})
			for _, e := range p.Events() {
				open++
				if len(c.denied) < 5 {
					c.denied = append(c.denied, string(e.Kind)+" "+short.Replace(e.Target))
				}
			}
		}
		choices = append(choices, c)
	}
	return choices, open, nil
}

// measure fills in the size and the lint and invariant results of the policy.
func (s *Session) measure(step *Step) error {
	const name = "now.yaml"
	if err := s.write(name, s.rules); err != nil {
		return err
	}
	doc, err := s.load(name)
	if err != nil {
		return err
	}
	// Any directories do: what is counted does not depend on them.
	rv := policy.Resolver{Dirs: policy.Dirs{Home: "/Users/dev", RealHome: "/Users/dev", Workspace: "/work/app", Tmp: "/private/tmp/run"}}
	p, err := rv.Resolve(doc)
	if err != nil {
		return err
	}
	sum := lint.Summarize(doc, lint.Lint(p, doc))
	step.Rules, step.Errors, step.Warnings = sum.RulesOutsidePresets, sum.Errors, sum.Warnings
	step.Broken = len(lint.CheckInvariants(p, lint.DefaultInvariants(p)))
	return nil
}

func (s *Session) load(name string) (*policy.Document, error) {
	return policy.Loader{Presets: presets.FS}.Load(filepath.Join(s.Dir, name))
}

// write stores the first policy plus the given rules.
func (s *Session) write(name string, rules []analyze.Rule) error {
	var b strings.Builder
	b.WriteString("version: 0\nextends: [./start.yaml]\n")
	section := func(name string, keys ...string) {
		first := true
		for _, key := range keys {
			var lines []string
			for _, r := range rules {
				if r.Section == name+"."+key {
					line := "- " + strconv.Quote(r.Pattern)
					if name, value, ok := strings.Cut(r.Pattern, "="); ok && r.Section == "env.set" {
						line = name + ": " + strconv.Quote(value)
					}
					lines = append(lines, "    "+line+"\n")
				}
			}
			if len(lines) == 0 {
				continue
			}
			if first {
				b.WriteString(name + ":\n")
				first = false
			}
			slices.Sort(lines)
			b.WriteString("  " + key + ":\n" + strings.Join(lines, ""))
		}
	}
	section("filesystem", "read", "write")
	section("network", "allow")
	section("exec", "allow")
	section("env", "set")
	return os.WriteFile(filepath.Join(s.Dir, name), []byte(b.String()), 0o644)
}
