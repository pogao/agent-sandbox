package generate

import (
	"maps"
	"slices"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// Fit is a preset that answers some of what a policy leaves undecided.
type Fit struct {
	Preset string
	// Answers counts the accesses that this preset allows or denies, and that
	// the presets before it in the list do not.
	Answers int
}

// Fits names the presets that would answer the undecided accesses of a run, the
// most useful first, and says how many accesses are undecided. A program loads
// its files one after the other, so a denied run shows the first missing one
// only. A preset holds the rest.
func Fits(p *policy.Policy, t *event.Trace, presets map[string]*policy.Policy) (fits []Fit, undecided int) {
	var open []event.Event
	for _, e := range t.Events() {
		if t.Mode != "enforce" && e.Verdict == event.Deny {
			continue // a request that recording refused; only the author can grant it
		}
		if d := policy.Decide(p, e); !d.Allow && d.Reason == policy.ByDefault && e.RawOp != event.OpProxyPaid {
			open = append(open, e)
		}
	}
	undecided = len(open)
	for {
		best, rest := Fit{}, open
		for _, name := range slices.Sorted(maps.Keys(presets)) {
			var left []event.Event
			for _, e := range open {
				if d := policy.Decide(presets[name], e); !d.Allow && d.Reason != policy.ByDeny {
					left = append(left, e)
				}
			}
			if n := len(open) - len(left); n > best.Answers {
				best, rest = Fit{Preset: name, Answers: n}, left
			}
		}
		if best.Answers == 0 {
			return fits, undecided
		}
		fits, open = append(fits, best), rest
	}
}
