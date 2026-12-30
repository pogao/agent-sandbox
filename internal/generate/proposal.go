package generate

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// Proposal is one allow entry that a trace gives a reason for.
type Proposal struct {
	Section string // as in policy.Rule: "filesystem.read", "network.allow", ...
	Pattern string // as a policy file writes it; NAME=value for "env.set"
	// Why says on what grounds the pattern covers more than what was seen. It
	// is empty for an exact entry.
	Why  string
	from []*access
}

// Evidence is what the traces show for a proposal.
type Evidence struct {
	Events int   // distinct events
	Writes int   // those that were writes, for a write rule that covers reads too
	Runs   []int // indexes of the traces, in the order given
	Procs  []string
}

// Events returns what the traces show for a proposal.
func (p Proposal) Events() []event.Event {
	var out []event.Event
	for _, a := range p.from {
		out = append(out, a.Event)
	}
	return out
}

func (p Proposal) Severity() Severity { return SeverityOf(p.Section, p.Pattern) }

func (p Proposal) Evidence() Evidence {
	e := Evidence{Events: len(p.from)}
	runs, procs := map[int]bool{}, map[string]bool{}
	for _, a := range p.from {
		if p.Section == "filesystem.write" && a.Kind == event.FSWrite {
			e.Writes++
		}
		runs[a.run] = true
		for _, name := range a.procs {
			procs[name] = true
		}
	}
	e.Runs, e.Procs = sortedKeys(runs), sortedKeys(procs)
	return e
}

func sortedKeys[K cmp.Ordered](m map[K]bool) []K {
	out := make([]K, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// comment is the evidence in one line. Total is the number of traces.
func (p Proposal) comment(total int) string {
	s := p.Evidence().text(total)
	if p.Why != "" {
		s += "; " + p.Why
	}
	return s
}

func (e Evidence) text(total int) string {
	s := plural(e.Events, "event")
	if e.Writes > 0 && e.Writes < e.Events {
		s += fmt.Sprintf(" (%s)", plural(e.Writes, "write"))
	}
	if total > 1 {
		s += fmt.Sprintf(" in %d of %d traces", len(e.Runs), total)
	}
	return s + by(e.Procs)
}

func by(procs []string) string {
	const most = 4
	if len(procs) == 0 {
		return ""
	}
	s := " by " + strings.Join(procs[:min(most, len(procs))], ", ")
	if n := len(procs) - most; n > 0 {
		s += fmt.Sprintf(" and %d more", n)
	}
	return oneLine(s)
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// oneLine keeps text from a trace inside a YAML comment or a list item.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || r == '\uFEFF' {
			return '?'
		}
		return r
	}, s)
}

// Add returns a copy of the document with the proposals as extra allow rules.
func Add(doc *policy.Document, rules []Proposal) *policy.Document {
	out := *doc
	for _, l := range []*[]policy.Text{&out.Read, &out.Write, &out.NetAllow, &out.ExecAllow} {
		*l = slices.Clip(*l)
	}
	for _, r := range rules {
		text := policy.Text{Value: r.Pattern, Origin: policy.Origin{File: "proposal"}}
		switch r.Section {
		case "filesystem.read":
			out.Read = append(out.Read, text)
		case "filesystem.write":
			out.Write = append(out.Write, text)
		case "network.allow":
			out.NetAllow = append(out.NetAllow, text)
		case "exec.allow":
			out.ExecAllow = append(out.ExecAllow, text)
		case "env.set":
			name, value, _ := strings.Cut(r.Pattern, "=")
			out.EnvSet = append(slices.Clip(out.EnvSet), policy.Setting{Name: policy.Text{Value: name, Origin: text.Origin}, Value: policy.Text{Value: value, Origin: text.Origin}})
		}
	}
	return &out
}

// inOrder sorts proposals the way a policy file lists them: by section, then
// the run's own directories, the home, and the rest of the system.
func inOrder(rules []Proposal) {
	section := func(p Proposal) int { return slices.Index(sections, p.Section) }
	root := func(p Proposal) int {
		return slices.Index([]string{workspace, tmp, home, realHome, ""}, parsePlace(strings.TrimPrefix(p.Pattern, "unix:")).root)
	}
	slices.SortFunc(rules, func(a, b Proposal) int {
		return cmp.Or(cmp.Compare(section(a), section(b)), cmp.Compare(root(a), root(b)), cmp.Compare(a.Pattern, b.Pattern))
	})
}

var sections = []string{"filesystem.read", "filesystem.write", "network.allow", "exec.allow", "env.set"}
