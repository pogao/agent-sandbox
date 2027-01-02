package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/backend/seatbelt"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/generate"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// denial says what the reader has to do about something that a run was refused.
type denial int

const (
	undecided denial = iota
	unexpected
	ruled
	onFloor
	guarded
	hidden
	// The rest is summed up instead of listed.
	searched
	notNeeded
	platform
)

var listed = []string{
	undecided:  "not covered by any rule (nobody has decided yet)",
	unexpected: "blocked although the policy allows it (please report this)",
	ruled:      "denied by a rule (already decided)",
	onFloor:    "on the built-in sensitive list (no policy can allow it)",
	guarded:    "on the built-in guarded list (only a rule that names the place opens it)",
	hidden:     "hidden by --anonymous, whatever the policy says",
}

func classify(p *policy.Policy, t *event.Trace, search generate.Search, e event.Event) (kind denial, detail string) {
	d := policy.Decide(p, e)
	switch {
	case d.Reason == policy.NoVocabulary:
		return platform, ""
	case e.RawOp == event.OpProxyPaid:
		return onFloor, "a paid model provider"
	case e.RawOp == event.OpProxyHandshake:
		return onFloor, "the TLS handshake named another host, named none, or was not TLS; asbx log --verdict deny shows which. A host whose port 443 carries something other than TLS goes under network.not_tls"
	case t.Anonymous && e.Kind == event.FSRead && seatbelt.Telltale(e.Target):
		return hidden, ""
	case d.Allow:
		return unexpected, ""
	case d.Reason == policy.ByFloor:
		return onFloor, ""
	case d.Reason == policy.ByGuard:
		return guarded, strings.TrimPrefix(d.Rule, "guarded ")
	case d.Reason == policy.NotNeeded:
		return notNeeded, ""
	case d.Reason == policy.ByDeny && strings.HasPrefix(d.Rule, "filesystem.guard_write "):
		return ruled, "by " + d.Rule + " at " + d.Origin.String() + "; a write rule that names this file exactly, in an --overlay, opens it"
	case d.Reason == policy.ByDeny:
		return ruled, "by " + d.Rule + " at " + d.Origin.String()
	case search.Only(e):
		return searched, ""
	}
	return undecided, d.Note
}

// denialReport is the main feedback while writing a policy. It separates what
// somebody decided from what nobody has decided yet. The hint names presets.
func denialReport(p *policy.Policy, t *event.Trace, trace, file string, overlays []string, hint string) string {
	search := generate.SearchOf(t)
	found := map[denial][]string{}
	for _, e := range t.Events() {
		if e.Verdict != event.Deny {
			continue
		}
		kind, detail := classify(p, t, search, e)
		if kind == searched {
			found[kind] = append(found[kind], e.Target)
			continue
		}
		line := fmt.Sprintf("%-11s %s", e.Kind, tilde(p.Dirs, e.Target))
		if e.Proc != "" && e.Proc != "proxy" {
			line += "  (" + e.Proc + ")"
		}
		if line = event.OneLine(line); detail != "" { // a rule and where it was written
			line += "  " + event.Homes{Home: p.Dirs.Home, RealHome: p.Dirs.RealHome}.Text(detail)
		}
		found[kind] = append(found[kind], line)
	}

	var b strings.Builder
	say := func(format string, args ...any) { fmt.Fprintf(&b, "asbx: "+format+"\n", args...) }
	all := "asbx policy check --policy " + file + " " + trace
	if t.Incomplete != "" {
		say("the record of this run may be incomplete: %s", t.Incomplete)
	}
	for kind, title := range listed {
		const most = 20
		lines := found[denial(kind)]
		if len(lines) == 0 {
			continue
		}
		slices.Sort(lines)
		say("%d %s:", len(lines), title)
		for _, l := range lines[:min(most, len(lines))] {
			fmt.Fprintln(&b, "  "+l)
		}
		if more := len(lines) - most; more > 0 {
			fmt.Fprintf(&b, "  and %d more; %s lists all\n", more, all)
		}
	}
	for _, l := range registryLines(p, t.Events()) {
		say("%s", l)
	}
	if len(found[searched]) > 0 {
		const most = 8
		areas := generate.Areas(t, found[searched])
		more := ""
		if len(areas) > most {
			more = fmt.Sprintf(", and %d more", len(areas)-most)
		}
		say("%s", event.OneLine(fmt.Sprintf("%s searched the disk and was refused in %d places: %s%s",
			strings.Join(search.Programs, " and "), len(areas), strings.Join(areas[:min(most, len(areas))], ", "), more)))
		b.WriteString("  A search skips what it may not see. If the work needed one of them, add that one under filesystem.read.\n")
	}
	if n := len(found[notNeeded]); n > 0 {
		say("%d denied that the policy or its presets list as not needed; %s names the rules", n, all)
	}
	if n := len(found[platform]); n > 0 {
		say("%d system operations outside the policy language were denied too; most programs do without them", n)
	}
	procs, services := trustRefusals(t)
	if len(services) > 0 {
		say("%s", event.OneLine(fmt.Sprintf("%s could not check a TLS certificate: the sandbox refused %s, the system's check, because it fetches the addresses named in a certificate, around the proxy. \"A program cannot check a TLS certificate\" in docs/troubleshooting.md says what to do",
			strings.Join(procs, " and "), strings.Join(services, " and "))))
	}

	suggest := "asbx policy suggest --policy " + file
	for _, o := range overlays {
		suggest += " --overlay " + o
	}
	good, open := t.ExitCode == 0, len(found[undecided]) > 0
	if good && open {
		// Half of what a hasty author accepts was never needed (docs/FINDINGS.md, Q7).
		say("if the work got done, nothing needed the undecided ones. Leave them denied, or list them under not_needed to record that.")
	}
	if hint != "" {
		say("%s", hint)
	}
	switch {
	case good && open:
		say("if it did not, see what rules would allow them:\n  %s %s", suggest, trace)
	case open:
		say("to see what rules would allow the undecided ones:\n  %s %s", suggest, trace)
	case hint != "":
	case len(services) > 0: // the line above names the cause and the page
	case good:
		// An agent ends well even when a tool it ran did not.
		but := ""
		if len(found[searched]) > 0 {
			but = "apart from the search, "
		}
		say("%snothing is left to decide. If the work did not get done, record the command once with asbx observe, on content you trust.", but)
	default:
		why := "nothing here explains why the command failed"
		if len(found[ruled])+len(found[onFloor])+len(found[unexpected])+len(found[hidden])+len(found[searched])+len(found[notNeeded]) > 0 {
			why = "if the denials above do not explain why the command failed, nothing here does"
		}
		// access(2) is refused without a report.
		say("%s. A program that checks a file before it opens it leaves no trace of the refusal.", why)
		say("record the command once with asbx observe, on content you trust, and give that trace to asbx policy suggest --policy %s", file)
	}
	return b.String()
}

// trustRefusals names the programs that were refused a service that checks
// certificates, and the services, whatever refused them: the baseline, or a
// not_needed entry such as toolchain/go's. Nothing else in the report would
// explain the failure that follows.
func trustRefusals(t *event.Trace) (procs, services []string) {
	for _, e := range t.Events() {
		name, ok := strings.CutPrefix(e.Target, "mach-lookup ")
		if e.Verdict != event.Deny || e.Kind != event.Platform || !ok || !slices.Contains(policy.TrustServices, name) {
			continue
		}
		services = append(services, name)
		if e.Proc != "" {
			procs = append(procs, e.Proc)
		}
	}
	slices.Sort(procs)
	slices.Sort(services)
	if procs = slices.Compact(procs); len(procs) == 0 {
		procs = []string{"a program"}
	}
	return procs, slices.Compact(services)
}
