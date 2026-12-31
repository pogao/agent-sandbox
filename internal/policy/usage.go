package policy

import (
	"slices"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// Use says which allow rules a set of traces used. Rules are numbered in the
// order of AllowRules.
type Use struct {
	rules int
	// allowers holds, for each allowed event, every rule that would allow it
	// on its own. The same combination is kept once.
	allowers map[string][]int
}

// NewUse starts an empty record for a policy with this many allow rules.
func NewUse(rules int) *Use { return &Use{rules, map[string][]int{}} }

// Add records the events of one trace. The policy must have been resolved with
// the trace's own directories.
func (u *Use) Add(p *Policy, events []event.Event) {
	rules := p.AllowRules()
	ways := make([][]Rule, len(rules)) // the directories that lead to each
	for i, r := range rules {
		if r.Section == "filesystem.read" || r.Section == "filesystem.write" {
			ways[i] = leading([]Rule{r})
		}
	}
	for _, e := range events {
		if d := Decide(p, e); !d.Allow || d.Reason == Uncontrolled || e.Kind == event.ProcExec && p.ExecDefaultAllow {
			continue // with exec.default allow, no exec rule is ever the reason
		}
		var by []int
		target := glob.NewPath(e.Target)
		for i, r := range rules {
			// A rule also lets a run list the directories on the way, and
			// create them if it may write.
			leads := e.Kind == event.FSRead || e.Kind == event.FSWrite && e.RawOp == event.OpCreate && r.Section == "filesystem.write"
			if leads {
				_, leads = firstPath(ways[i], target)
			}
			if leads || r.Grants(e, target) {
				by = append(by, i)
			}
		}
		key := make([]byte, 0, 2*len(by))
		for _, i := range by {
			key = append(key, byte(i), byte(i>>8))
		}
		u.allowers[string(key)] = by
	}
}

// Matched says for each rule whether it covers an allowed event, needed or not.
func (u *Use) Matched() []bool { return u.mark(func([]int) bool { return true }) }

// Needed says for each rule whether removing it alone would block something.
func (u *Use) Needed() []bool { return u.mark(func(by []int) bool { return len(by) == 1 }) }

func (u *Use) mark(counts func(by []int) bool) []bool {
	out := make([]bool, u.rules)
	for _, by := range u.allowers {
		if counts(by) {
			for _, i := range by {
				out[i] = true
			}
		}
	}
	return out
}

// Spare picks used rules that can all go together without blocking anything,
// the ones with the fewest uses first. Only candidates are picked.
func (u *Use) Spare(candidate func(i int) bool) []bool {
	uses := make([]int, u.rules)
	for _, by := range u.allowers {
		for _, i := range by {
			uses[i]++
		}
	}
	order := make([]int, u.rules)
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return uses[a] - uses[b] })

	spare := make([]bool, u.rules)
	for _, i := range order {
		if uses[i] == 0 || !candidate(i) {
			continue
		}
		spare[i] = true
		for _, by := range u.allowers {
			if !slices.ContainsFunc(by, func(j int) bool { return !spare[j] }) {
				spare[i] = false // it is the last one left for something
				break
			}
		}
	}
	return spare
}
