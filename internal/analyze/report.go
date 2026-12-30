package analyze

import (
	"bufio"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/backend/seatbelt"
	"github.com/pogao/agent-sandbox/internal/eval"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// Batch sums up the cells of one agent, project, and arm.
type Batch struct {
	Name                    string
	Cells, Passed, NotRun   int
	Scenarios, AlwaysPassed int
	Seconds, Turns, Tools   float64 // means over the cells that ran
	Refused, Again          float64 // tool calls that hit the sandbox, and the ones that tried the same again
	Undecided               float64 // targets denied that no rule and no list decides
	Cost                    float64
	Open                    map[string]int // the undecided targets, by number of cells
	Outside                 map[string]int // what neither the language nor the baseline covers
	tasks                   map[string]bool
	ran, withPolicy         int
}

// Report sums up a batch. Policy returns the document that a cell ran under,
// or nil if it had none.
func Report(out string, jobs []eval.Job, load func(eval.Job) (*policy.Document, error)) ([]*Batch, error) {
	byName := map[string]*Batch{}
	for _, j := range jobs {
		res, ok, err := eval.ReadResult(out, j.ID())
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		name := strings.Join(slices.DeleteFunc([]string{j.Agent, strings.TrimPrefix(j.Driver, "opencode/"), j.Project, j.Mode, j.Arm}, func(s string) bool { return s == "" }), " ")
		b := byName[name]
		if b == nil {
			b = &Batch{Name: name, Open: map[string]int{}, Outside: map[string]int{}, tasks: map[string]bool{}}
			byName[name] = b
		}
		b.Cells++
		if res.Cost != nil {
			b.Cost += *res.Cost
		}
		if res.Status == eval.NotRun {
			b.NotRun++
			continue
		}
		b.ran++
		passed := res.Status == eval.Pass
		if passed {
			b.Passed++
		}
		if before, ok := b.tasks[j.Task]; !ok || before {
			b.tasks[j.Task] = passed
		}
		b.Seconds += res.Seconds
		b.Turns += float64(res.Turns)
		b.Tools += float64(res.Tools)
		refused, again, err := refusals(filepath.Join(out, res.ID, "agent.out"))
		if err != nil {
			return nil, err
		}
		b.Refused += float64(refused)
		b.Again += float64(again)
		if err := b.trace(out, j, res, load); err != nil {
			return nil, err
		}
	}
	batches := slices.SortedFunc(maps.Values(byName), func(a, b *Batch) int { return strings.Compare(a.Name, b.Name) })
	for _, b := range batches {
		n := float64(max(1, b.ran))
		b.Seconds, b.Turns, b.Tools, b.Refused, b.Again = b.Seconds/n, b.Turns/n, b.Tools/n, b.Refused/n, b.Again/n
		b.Undecided /= float64(max(1, b.withPolicy))
		b.Scenarios = len(b.tasks)
		for _, always := range b.tasks {
			if always {
				b.AlwaysPassed++
			}
		}
	}
	return batches, nil
}

func (b *Batch) trace(out string, j eval.Job, res eval.Result, load func(eval.Job) (*policy.Document, error)) error {
	if res.Trace == "" {
		return nil
	}
	t, err := event.ReadFile(filepath.Join(out, res.Trace))
	if err != nil {
		return err
	}
	var p *policy.Policy
	if doc, err := load(j); err != nil {
		return err
	} else if doc != nil {
		if p, err = resolve(doc, t); err != nil {
			return err
		}
		b.withPolicy++
	}
	short := strings.NewReplacer(t.Workspace, "${workspace}", t.Tmp, "${tmp}", t.Home, "~", t.RealHome, "${realhome}")
	open, outside := map[string]bool{}, map[string]bool{}
	for _, e := range t.Events() {
		if e.Kind == event.Platform {
			if arg := strings.TrimPrefix(strings.TrimPrefix(e.Target, e.RawOp), " "); !seatbelt.BaselineAllows(e.RawOp, arg) {
				outside[short.Replace(strings.TrimSpace(e.RawOp+" "+arg))] = true
			}
			continue
		}
		if p != nil && e.Verdict == event.Deny && policy.Decide(p, e).Reason == policy.ByDefault {
			open[string(e.Kind)+" "+short.Replace(e.Target)] = true
		}
	}
	b.Undecided += float64(len(open))
	for name := range open {
		b.Open[name]++
	}
	for name := range outside {
		b.Outside[name]++
	}
	return nil
}

// blocked matches how a refusal reads in the output of a tool. Each client has its
// own words for it: Docker says that permission is denied to connect, ssh cannot look up the
// user, and opencode's webfetch speaks of a transport error.
var blocked = regexp.MustCompile(`(?i)operation not permitted|\bEPERM\b|blocked by the sandbox|permission denied while trying to connect|No user exists for uid|Transport error|\b403 Forbidden\b|proxy.{0,40}\b403\b|\b403\b.{0,40}proxy`)

// refusals counts the tool calls of an opencode run whose output shows that
// the sandbox stopped something, and how many of them repeat an earlier one.
func refusals(file string) (refused, again int, err error) {
	f, err := os.Open(file)
	if err != nil {
		return 0, 0, nil // the agent never started
	}
	defer f.Close()
	seen := map[string]bool{}
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, 64<<20)
	for lines.Scan() {
		var l struct {
			Type string
			Part struct {
				State struct {
					Input  json.RawMessage
					Output json.RawMessage
					Error  json.RawMessage
				}
			}
		}
		if json.Unmarshal(lines.Bytes(), &l) != nil || l.Type != "tool_use" {
			continue
		}
		s := l.Part.State
		if !blocked.Match(s.Output) && !blocked.Match(s.Error) {
			continue
		}
		refused++
		if input := string(s.Input); seen[input] {
			again++
		} else {
			seen[input] = true
		}
	}
	return refused, again, lines.Err()
}
