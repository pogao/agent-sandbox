package generate

import (
	"maps"
	"slices"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// remedy is a setting that lets a program do without something the sandbox
// denies. It removes the cause of a denial and grants nothing.
type remedy struct {
	op, target string
	proc       string // the program known to honor the setting
	name       string
	value      string
	why        string
}

var remedies = []remedy{{
	op: "mach-lookup", target: "com.apple.trustd.agent", proc: "go",
	name: "SSL_CERT_FILE", value: "/etc/ssl/cert.pem",
	why: "makes Go 1.27 and later check certificates itself, instead of asking a system service that is denied",
}}

// remedied collects the denials that a setting would avoid. Accesses that no
// remedy fits are left alone.
type remedied map[int][]*access

func (m remedied) add(a *access, doc *policy.Document) bool {
	for i, r := range remedies {
		if a.Kind == event.Platform && a.RawOp == r.op && a.Target == r.op+" "+r.target &&
			slices.Contains(a.procs, r.proc) && !passed(doc, r.name) {
			m[i] = append(m[i], a)
			return true
		}
	}
	return false
}

// Avoidable returns the settings that would have spared a run a denial.
func Avoidable(doc *policy.Document, t *event.Trace) []Proposal {
	m := remedied{}
	procs := processes(t)
	for _, e := range t.Events() {
		if e.Verdict == event.Deny {
			m.add(&access{Event: e, procs: append(procs[eventKey{e.Kind, e.Target, e.Verdict}], e.Proc)}, doc)
		}
	}
	return m.proposals()
}

func (m remedied) proposals() []Proposal {
	var out []Proposal
	for _, i := range slices.Sorted(maps.Keys(m)) {
		r := remedies[i]
		out = append(out, Proposal{Section: "env.set", Pattern: r.name + "=" + r.value, Why: r.why, from: m[i]})
	}
	return out
}
