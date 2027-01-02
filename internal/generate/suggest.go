package generate

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// maxExact is the most entries an option may list one by one. Beyond that, a
// list is not narrower in any way a reader could check.
const maxExact = 8

// Option is one way to allow what a suggestion is about.
type Option struct {
	Rules []Proposal
	// Widens names the existing rules that this one would make broader.
	Widens []string
}

// Severity is that of the worst rule of the option.
func (o Option) Severity() Severity {
	worst := Low
	for _, r := range o.Rules {
		if s := r.Severity(); s == Broad || s == Medium && worst == Low {
			worst = s
		}
	}
	return worst
}

// Suggestion is one decision for the author.
type Suggestion struct {
	// Options are ordered from the narrowest to the widest.
	Options []Option
	// General is the option that generate would write at the same thresholds.
	General int
}

// Advice is the answer to the denials of one or more runs.
type Advice struct {
	Suggestions []Suggestion
	Notes       []Note

	study   *study
	denials int
	settled int
}

// Suggest proposes additions to a policy. From an enforced run it works on
// what was denied, from an observed run on what the policy would deny. It
// leaves alone what a rule or the sensitive list decided.
func Suggest(doc *policy.Document, in []Input, o Options) (*Advice, error) {
	if len(in) == 0 {
		return nil, errors.New("no traces to suggest from")
	}
	s := newStudy(in, o)
	base, err := s.resolve(doc, nil)
	if err != nil {
		return nil, err
	}
	adv := &Advice{study: s}
	n := notebook{study: s}
	var need, asked []*access
	for _, a := range s.accesses() {
		observed := s.runs[a.run].Mode != "enforce"
		if a.Kind == event.FSMeta || a.Kind == event.Plumbing || !observed && a.Verdict == event.Allow && a.Kind == event.Platform {
			continue
		}
		t, detail := s.sort(a, base[a.run])
		if t == covered || t == notNeeded {
			if t == covered && a.Verdict == event.Deny && a.Kind != event.Platform {
				adv.settled++
			}
			continue
		}
		if t != platformOp && t != trustService {
			adv.denials++
		}
		switch {
		case t != grantable:
			n.add(t, a, detail)
		case observed && a.Verdict == event.Deny:
			asked = append(asked, a)
		default:
			need = append(need, a)
		}
	}

	rules, _, err := s.cover(doc, need)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		adv.Suggestions = append(adv.Suggestions, s.options(r, base, need))
	}
	requests, _, err := s.cover(Add(doc, rules), asked)
	if err != nil {
		return nil, err
	}
	n.requests(requests)
	adv.Notes = n.finish()
	return adv, nil
}

// options builds the ladder around one proposal: narrower ones that cover the
// same events, the proposal itself, a refused directory with what is in it, and
// one step wider.
func (s *study) options(p Proposal, base []*policy.Policy, need []*access) Suggestion {
	var ladder [][]Proposal
	if p.Why != "" {
		for _, t := range []Thresholds{{}, {Siblings: s.Siblings}} {
			ladder = append(ladder, s.again(p, t))
		}
	}
	ladder = append(ladder, []Proposal{p})
	if c, ok := s.contents(p, need); ok {
		ladder = append(ladder, []Proposal{c})
	}
	if w, ok := s.wider(p, base, need); ok {
		ladder = append(ladder, []Proposal{w})
	}

	var out Suggestion
	seen := map[string]bool{}
	for _, rules := range ladder {
		var key []string
		for _, r := range rules {
			key = append(key, r.Section+" "+r.Pattern)
		}
		k := strings.Join(key, "\n")
		if len(rules) == 0 || seen[k] || len(rules) > maxExact {
			continue
		}
		seen[k] = true
		if k == p.Section+" "+p.Pattern {
			out.General = len(out.Options)
		}
		out.Options = append(out.Options, Option{Rules: rules, Widens: s.widens(rules, base)})
	}
	return out
}

// again covers the events of a proposal at other thresholds.
func (s *study) again(p Proposal, t Thresholds) []Proposal {
	other := *s
	other.Thresholds = t
	other.unstable = map[string]bool{}
	var out []Proposal
	switch {
	case p.Pattern == "localhost:*":
		fixed := map[string][]*access{}
		for _, a := range p.from {
			port, _ := loopbackPort(a.Target)
			if port == 0 || port >= firstEphemeral {
				return nil // another number next time
			}
			fixed[fmt.Sprintf("localhost:%d", port)] = append(fixed[fmt.Sprintf("localhost:%d", port)], a)
		}
		for text, from := range fixed {
			out = append(out, Proposal{Section: p.Section, Pattern: text, from: from})
		}
	case p.Section == "network.allow":
		out = other.network(p.from)
	case p.Section == "filesystem.write":
		// What was only read needs no more than a read rule.
		var reads []*access
		writes := slices.DeleteFunc(slices.Clone(p.from), func(a *access) bool { return a.Kind != event.FSWrite })
		out = other.files(p.Section, t, writes)
		if len(out) > maxExact {
			return nil // too long to offer already
		}
		granted := s.granting(out...)
		for _, a := range p.from {
			if a.Kind == event.FSRead && !granted(a) {
				reads = append(reads, a)
			}
		}
		out = append(out, other.files("filesystem.read", t, reads)...)
	default:
		out = other.files(p.Section, t, p.from)
	}
	inOrder(out)
	return out
}

// contents offers a directory with what is in it, when the run was refused the
// directory. Nothing in the trace can show the files that it would have used
// next, and a rule for the directory alone leads to the next refusal.
func (s *study) contents(p Proposal, need []*access) (Proposal, bool) {
	c := Proposal{Section: p.Section, Why: "the directory with what is in it"}
	if p.Section != "filesystem.read" && p.Section != "filesystem.write" || p.Why != "" {
		return c, false
	}
	at := parsePlace(p.Pattern)
	write := p.Section == "filesystem.write"
	dir := write && holdsPrograms(at.last()) || slices.ContainsFunc(p.from, func(a *access) bool { return a.dir })
	if at.own() || !dir || s.isCeiling(at) || !s.clearOfFloor(at.child("**"), write) {
		return c, false
	}
	c.Pattern = at.child("**").String()
	c.from = s.granted(c, need)
	return c, true
}

func (s *study) granted(p Proposal, need []*access) []*access {
	granted := s.granting(p)
	return slices.DeleteFunc(slices.Clone(need), func(a *access) bool { return !granted(a) })
}

// granting resolves proposals once for each run, and then says of any event
// whether one of them allows it.
func (s *study) granting(proposals ...Proposal) func(*access) bool {
	rules := make([][]policy.Rule, len(s.runs))
	for run := range rules {
		for _, p := range proposals {
			if r, ok := s.rule(p, run); ok {
				rules[run] = append(rules[run], r)
			}
		}
	}
	return func(a *access) bool {
		target := glob.NewPath(a.Target)
		return slices.ContainsFunc(rules[a.run], func(r policy.Rule) bool { return r.Grants(a.Event, target) })
	}
}

// wider offers the next larger thing that still has a meaning: the directory
// around a path, or the domain around several hosts.
func (s *study) wider(p Proposal, base []*policy.Policy, need []*access) (Proposal, bool) {
	w := Proposal{Section: p.Section}
	if p.Section == "network.allow" {
		h, err := policy.ParseHost(p.Pattern)
		if err != nil {
			return w, false
		}
		host, port, ok := h.Name()
		if !ok {
			return w, false
		}
		var others []string
		for _, a := range need {
			others = append(others, a.Target)
		}
		for _, r := range base[0].NetAllow {
			if host, port, ok := r.Host.Name(); ok {
				others = append(others, fmt.Sprintf("%s:%d", host, port))
			}
		}
		if w.Pattern, ok = domainFor(fmt.Sprintf("%s:%d", host, port), others); !ok {
			return w, false
		}
		w.Why = "every name under the domain, also ones that do not exist yet"
	} else {
		at := parsePlace(p.Pattern)
		if at.own() && p.Section != "exec.allow" {
			return w, false
		}
		dir, _ := at.parent()
		if at.last() == "**" {
			dir, _ = dir.parent()
		}
		if len(dir.segs) == 0 || s.isCeiling(dir) || !s.clearOfFloor(dir.child("**"), p.Section == "filesystem.write") {
			return w, false
		}
		w.Pattern, w.Why = dir.child("**").String(), "the directory around it"
	}
	w.from = s.granted(w, need)
	return w, true
}

// rule resolves a proposal for one run.
func (s *study) rule(p Proposal, run int) (policy.Rule, bool) {
	r := policy.Rule{Section: p.Section, Text: p.Pattern}
	text := p.Pattern
	if p.Section == "network.allow" {
		h, err := policy.ParseHost(text)
		r.Host = h
		return r, err == nil
	}
	at := parsePlace(text)
	base, ok := "/", true
	if at.root != "" {
		base, ok = baseDir(s.runs[run].dirs, at.root)
	}
	rest := ""
	if len(at.segs) > 0 {
		rest = "/" + strings.Join(at.segs, "/")
	}
	pat, err := glob.Under(base, rest)
	r.Path = pat
	return r, ok && err == nil
}

// widens finds the rules of the policy that an option goes beyond: those it
// contains, and read rules where it adds writing.
func (s *study) widens(rules []Proposal, base []*policy.Policy) []string {
	var out []string
	for i, p := range base {
		for _, old := range p.AllowRules() {
			text := old.String() + " (" + old.Origin.String() + ")"
			if slices.Contains(out, text) {
				continue
			}
			if slices.ContainsFunc(rules, func(n Proposal) bool { r, ok := s.rule(n, i); return ok && goesBeyond(r, old) }) {
				out = append(out, text)
			}
		}
	}
	return out
}

func goesBeyond(r, old policy.Rule) bool {
	if r.Section == "network.allow" {
		if old.Section != r.Section {
			return false
		}
		if host, port, ok := old.Host.Name(); ok {
			if h, _, named := r.Host.Name(); named && h == host {
				return true // another port of the same host
			}
			return r.Host.Match(fmt.Sprintf("%s:%d", host, port), false)
		}
		oldPort, ok := old.Host.Loopback()
		port, local := r.Host.Loopback()
		return ok && local && port == 0 && oldPort != 0
	}
	contains, inside := r.Path.Covers(old.Path), old.Path.Covers(r.Path)
	if r.Section == old.Section {
		return contains && !inside
	}
	return r.Section == "filesystem.write" && old.Section == "filesystem.read" && (contains || inside)
}

// Rules lists the chosen option of every suggestion: the general one, or the
// narrowest.
func (adv *Advice) Rules(general bool) []Proposal {
	var out []Proposal
	for _, s := range adv.Suggestions {
		out = append(out, s.Options[s.pick(general)].Rules...)
	}
	return out
}

func (s Suggestion) pick(general bool) int {
	if general {
		return s.General
	}
	return 0
}

// YAML renders the suggestions as a policy file that can be pasted into a
// policy or passed to asbx run as an overlay. One option of each is active,
// the others stand beside it as comments.
func (adv *Advice) YAML(general bool) string {
	var b strings.Builder
	total := len(adv.study.runs)
	if len(adv.Suggestions) == 0 {
		b.WriteString("# Nothing to add.\nversion: 0\n")
		return b.String()
	}
	b.WriteString("# Suggested additions. No file was changed. Each number is one decision; the narrowest option comes first.\n")
	b.WriteString("# Paste what you accept into the policy, or pass this text to asbx run --overlay to accept it for one run.\n")
	b.WriteString("version: 0\n")
	var entries []entry
	for i, s := range adv.Suggestions {
		pick := s.pick(general)
		var narrower, wider []string
		for j, o := range s.Options {
			line := o.label(total) + ": " + o.patterns()
			switch {
			case j < pick:
				narrower = append(narrower, "   or narrower, "+line)
			case j > pick:
				wider = append(wider, "   or wider, "+line)
			}
		}
		chosen := s.Options[pick]
		for j, r := range chosen.Rules {
			e := entry{Proposal: r, comment: r.comment(total)}
			switch {
			case j == 0:
				e.before = append([]string{fmt.Sprintf("%d. %s", i+1, chosen.label(total))}, narrower...)
			case r.Section != chosen.Rules[j-1].Section:
				e.before = []string{fmt.Sprintf("%d, the other part", i+1)}
			}
			if j == len(chosen.Rules)-1 {
				e.after = wider
			}
			entries = append(entries, e)
		}
	}
	slices.SortStableFunc(entries, func(a, b entry) int {
		return cmp.Compare(slices.Index(sections, a.Section), slices.Index(sections, b.Section))
	})
	writeEntries(&b, entries)
	return b.String()
}

// patterns lists the entries of an option, naming the section only where it
// changes.
func (o Option) patterns() string {
	var b strings.Builder
	for i, r := range o.Rules {
		if i > 0 {
			b.WriteString(", ")
		}
		if len(o.Rules) > 1 && o.Rules[0].Section != o.Rules[len(o.Rules)-1].Section && (i == 0 || r.Section != o.Rules[i-1].Section) {
			b.WriteString(r.Section + " ")
		}
		b.WriteString(scalar(r.Pattern))
	}
	return b.String()
}

// label says what docs/design.md §7.3 asks for: the severity, whether it
// widens a rule, and how many traces need it.
func (o Option) label(total int) string {
	var from []*access
	for _, r := range o.Rules {
		from = append(from, r.from...)
	}
	s := "severity " + string(o.Severity())
	if len(o.Widens) > 0 {
		s += ", widens " + strings.Join(o.Widens[:min(3, len(o.Widens))], " and ")
		if n := len(o.Widens) - 3; n > 0 {
			s += fmt.Sprintf(" and %d more", n)
		}
	} else {
		s += ", a new rule"
	}
	return s + fmt.Sprintf(", needed by %d of %s", len(Proposal{from: from}.Evidence().Runs), plural(total, "trace"))
}

// Review renders what the suggestions leave out, as Markdown.
func (adv *Advice) Review() string {
	var b strings.Builder
	b.WriteString("# Review notes\n\n")
	covered := map[*access]bool{}
	for _, r := range adv.Rules(true) {
		for _, a := range r.from {
			covered[a] = true
		}
	}
	fmt.Fprintf(&b, "%s: %s not allowed by the policy. %s would cover %d of them; the rest are below.\n",
		plural(len(adv.study.runs), "trace"), plural(adv.denials, "event"), plural(len(adv.Suggestions), "suggestion"), len(covered))
	if adv.settled > 0 {
		fmt.Fprintf(&b, "%s denied in the run but allowed by the policy as it is now.\n", plural(adv.settled, "event"))
	}
	writeNotes(&b, adv.Notes)
	return b.String()
}
