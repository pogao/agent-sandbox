package policy

import "github.com/pogao/agent-sandbox/internal/event"

// Need says how one trace uses each allow rule, in the order of AllowRules.
type Need struct {
	// Needed is set if removing only that rule would change at least one
	// decision for the trace.
	Needed []bool
	// Matched is set if the rule covers an allowed event, needed or not.
	Matched []bool
}

// NeedOf computes which allow rules a trace needs. The policy must have been
// resolved with the trace's own directories.
func NeedOf(p *Policy, events []event.Event) Need {
	rules := p.AllowRules()
	n := Need{make([]bool, len(rules)), make([]bool, len(rules))}
	for _, e := range events {
		d := Decide(p, e)
		if !d.Allow || d.Reason == Uncontrolled {
			continue
		}
		only, count := -1, 0
		for i, r := range rules {
			if r.Grants(e) {
				n.Matched[i] = true
				only = i
				count++
			}
		}
		// With exec.default allow, no exec rule is ever the only reason.
		if count == 1 && !(e.Kind == event.ProcExec && p.ExecDefaultAllow) {
			n.Needed[only] = true
		}
	}
	return n
}
