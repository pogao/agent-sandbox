// Package generate turns recorded traces into policy text: a first draft from
// what runs were seen to use (Generate), and additions to a policy from what
// runs were denied (Suggest). It is pure: traces and policies in, text out.
//
// Both work the same way. Events that the policy does not cover become a tree
// of paths, the tree is generalized over names that will differ in the next
// run, and what cannot be granted by a rule becomes a note for the author.
package generate

import (
	"errors"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/lint"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// Draft is a generated policy.
type Draft struct {
	Extends []string
	Rules   []Proposal
	EnvPass []string
	Notes   []Note
	// Warning is the real-home-agent finding of the draft, written at its top.
	Warning string
	// PackageProxy is written as packages.proxy. The caller set it in the
	// document that Generate started from.
	PackageProxy string

	picked []Fit
	study  *study
	stats  stats
}

type stats struct{ events, presets, rules int }

// Generate writes a draft policy that allows what the traces show in use,
// apart from what the presets allow already. Presets is the merged document of
// the names in extends.
func Generate(presets *policy.Document, extends []string, in []Input, o Options) (*Draft, error) {
	if len(in) == 0 {
		return nil, errors.New("no traces to generate from")
	}
	s := newStudy(in, o)
	base, err := s.resolve(presets, nil)
	if err != nil {
		return nil, err
	}
	d := &Draft{Extends: extends, study: s}
	var need, asked, looked []*access
	n := notebook{study: s}
	for _, a := range s.accesses() {
		if a.Kind == event.FSMeta || a.Kind == event.Plumbing {
			continue
		}
		if a.Kind != event.Platform {
			d.stats.events++
		}
		switch t, detail := s.sort(a, base[a.run]); {
		case t == covered || t == notNeeded:
			if a.Kind == event.Platform {
				continue
			}
			d.stats.presets++
			if t == covered && a.Verdict == event.Deny {
				n.add(refusedButCovered, a, "")
			}
		case t == searched:
			looked = append(looked, a)
		case t != grantable:
			n.add(t, a, detail)
		case a.Verdict == event.Allow:
			need = append(need, a)
		default:
			asked = append(asked, a)
		}
	}

	var final []*policy.Policy
	if d.Rules, final, err = s.cover(presets, need); err != nil {
		return nil, err
	}
	if f, ok := lint.RealHomeAgentOf(final[0], presets); ok {
		d.Warning = f.Message
	}
	for _, a := range need {
		if policy.Decide(final[a.run], a.Event).Allow {
			d.stats.rules++
		} else {
			n.add(unresolved, a, "")
		}
	}
	for _, a := range looked {
		if policy.Decide(final[a.run], a.Event).Allow {
			d.stats.rules++
		} else {
			n.add(searched, a, "")
		}
	}
	asked = slices.DeleteFunc(asked, func(a *access) bool {
		allowed := policy.Decide(final[a.run], a.Event).Allow
		if allowed {
			d.stats.rules++
		}
		return allowed
	})
	requests, _, err := s.cover(Add(presets, d.Rules), asked)
	if err != nil {
		return nil, err
	}

	var secrets, rest []string
	d.EnvPass, secrets, rest = s.environment(presets)
	n.requests(requests)
	n.rules(d.Rules, need)
	n.environment(secrets, rest)
	n.traces()
	d.Notes = n.finish()
	return d, nil
}

// cover proposes rules for the accesses, on top of a policy. Writes come
// first, because write implies read. It returns the policy that results.
func (s *study) cover(doc *policy.Document, need []*access) ([]Proposal, []*policy.Policy, error) {
	var writes, reads, execs, nets []*access
	for _, a := range need {
		switch a.Kind {
		case event.FSWrite:
			writes = append(writes, a)
		case event.FSRead:
			reads = append(reads, a)
		case event.ProcExec:
			execs = append(execs, a)
		case event.NetConnect, event.NetListen:
			nets = append(nets, a)
		}
	}
	rules := s.files("filesystem.write", s.Thresholds, writes)
	p, err := s.resolve(doc, rules)
	if err != nil {
		return nil, nil, err
	}
	reads = slices.DeleteFunc(reads, func(a *access) bool {
		if !policy.Decide(p[a.run], a.Event).Allow {
			return false
		}
		// The read counts as evidence for the write rule that covers it.
		for i, r := range p[a.run].Write[len(p[a.run].Write)-len(rules):] {
			if r.Path.Match(a.Target) {
				rules[i].from = append(rules[i].from, a)
				break
			}
		}
		return true
	})
	rules = append(rules, s.files("filesystem.read", s.Thresholds, reads)...)
	rules = append(rules, s.files("exec.allow", Thresholds{WholeDirs: s.WholeDirs}, execs)...)
	rules = append(rules, s.network(nets)...)
	if rules, err = s.withoutLeading(doc, rules); err != nil {
		return nil, nil, err
	}
	inOrder(rules)
	p, err = s.resolve(doc, rules)
	return rules, p, err
}

// withoutLeading drops the rules for directories that only lead to what other
// rules cover. A file rule already lets a run list and create those.
func (s *study) withoutLeading(doc *policy.Document, rules []Proposal) ([]Proposal, error) {
	p, err := s.resolve(doc, rules)
	if err != nil {
		return nil, err
	}
	// What leads to a dropped directory also leads to what lies behind it, so
	// one look at the complete policy is enough.
	return slices.DeleteFunc(rules, func(r Proposal) bool {
		return strings.HasPrefix(r.Section, "filesystem.") && !strings.Contains(r.Pattern, "*") &&
			!slices.ContainsFunc(r.from, func(a *access) bool { _, ok := p[a.run].Leads(a.Event); return !ok })
	}), nil
}

func (s *study) files(section string, t Thresholds, accesses []*access) []Proposal {
	g := grower{study: s, Thresholds: t, section: section, write: section == "filesystem.write"}
	return g.grow(accesses)
}

// agents names what the traces recorded, for the header of the draft.
func (s *study) agents() string {
	names := map[string]bool{}
	for _, r := range s.runs {
		name := r.Agent
		if name == "" {
			name = r.Executable[strings.LastIndexByte(r.Executable, '/')+1:]
		}
		if name != "" {
			names[event.OneLine(name)] = true
		}
	}
	return strings.Join(sortedKeys(names), ", ")
}
