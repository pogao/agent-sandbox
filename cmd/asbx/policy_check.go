package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

const checkUsage = "policy check --policy FILE [--invariants FILE|builtin] [--json] [--workspace DIR] TRACE..."

// policyCheck applies a policy to recorded traces and lists what it would have
// denied, and which invariants it violates. It exits 1 if there is anything to
// list.
func policyCheck(args []string) error {
	fs := newFlags()
	file := fs.String("policy", "", "")
	invariants := fs.String("invariants", "", "")
	asJSON := fs.Bool("json", false, "")
	ws := fs.String("workspace", "", "")
	traces, err := parse(fs, checkUsage, args)
	if err != nil {
		return err
	}
	if len(traces) == 0 && *invariants == "" {
		return usageError(checkUsage)
	}
	if *asJSON && len(traces) > 0 {
		return errors.New("--json covers the invariants only; check the traces in a call of their own")
	}
	doc, err := loadDocument(*file)
	if err != nil {
		return err
	}
	bad := false
	if *invariants != "" {
		if err := checkInvariants(doc, *invariants, *ws, *asJSON); err != nil {
			if _, ok := err.(exitCode); !ok {
				return err
			}
			bad = true
		}
	}
	for _, path := range traces {
		t, err := event.ReadFile(path)
		if err != nil {
			return err
		}
		p, err := resolve(doc, policy.DirsOf(t))
		if err != nil {
			return err
		}
		if t.Incomplete != "" {
			fmt.Printf("%s: warning: this trace may lack events: %s\n", path, t.Incomplete)
		}
		if printWouldDeny(path, p, t.Events()) {
			bad = true
		}
	}
	if bad {
		return exitCode(1)
	}
	return nil
}

func printWouldDeny(path string, p *policy.Policy, events []event.Event) bool {
	type denied struct {
		e event.Event
		d policy.Decision
	}
	groups := map[policy.Reason][]denied{}
	decided, platform := 0, 0
	spared := map[string]int{} // events by the rule that calls them not needed
	for _, e := range events {
		d := policy.Decide(p, e)
		if d.Reason == policy.NoVocabulary {
			platform++
			continue
		}
		decided++
		if d.Reason == policy.NotNeeded {
			spared[d.Rule+"  "+d.Origin.String()]++
		} else if !d.Allow {
			groups[d.Reason] = append(groups[d.Reason], denied{e, d})
		}
	}
	n := len(groups[policy.ByDefault]) + len(groups[policy.ByDeny]) + len(groups[policy.ByFloor]) + len(groups[policy.ByGuard])
	fmt.Printf("%s: %d of %d distinct events would be denied\n", path, n, decided)
	for _, g := range []struct {
		reason policy.Reason
		title  string
	}{
		{policy.ByDefault, "not covered by any rule"},
		{policy.ByDeny, "denied by a rule"},
		{policy.ByFloor, "on the built-in sensitive list"},
		{policy.ByGuard, "on the built-in guarded list (only a rule that names the place opens it)"},
	} {
		if len(groups[g.reason]) == 0 {
			continue
		}
		fmt.Printf("  %s:\n", g.title)
		for _, x := range groups[g.reason] {
			note := x.d.Note
			if g.reason != policy.ByDefault {
				note = strings.TrimSpace(x.d.Rule + "  " + note)
			}
			line := event.OneLine(fmt.Sprintf("    %-11s %s  (%s)", x.e.Kind, x.e.Target, x.e.Proc))
			if note != "" {
				line += "  " + note
			}
			fmt.Println(line)
		}
	}
	if len(spared) > 0 {
		fmt.Println("  denied too, but not needed:")
		for _, rule := range slices.Sorted(maps.Keys(spared)) {
			fmt.Printf("    %-6d by %s\n", spared[rule], rule)
		}
	}
	if platform > 0 {
		fmt.Printf("  not judged: %d platform events the policy language cannot express\n", platform)
	}
	return n > 0
}
