package generate

import (
	"maps"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// wide is the number of unrelated places from which on the reads of a program
// count as a search of the disk. In the recordings of the evaluation a program
// that did its own work reached 14 of them on top of the preset base and 27
// without it, and the searches started at 65 (docs/FINDINGS.md, Q7).
const wide = 40

// Search tells the reads of a program that looked all over the disk, such as
// find or grep -r, from those that a task needs. The zero value knows of none.
type Search struct {
	procs  map[eventKey][]string
	places map[string][]string // for each program that searched
}

// SearchOf looks for searches among the reads that a policy leaves undecided.
func SearchOf(t *event.Trace, p *policy.Policy) Search {
	s := Search{procs: processes(t), places: map[string][]string{}}
	vars := variables(p.Dirs)
	seen := map[string]map[string]bool{}
	for _, e := range t.Events() {
		if e.Kind != event.FSRead || !strings.HasPrefix(e.Target, "/") {
			continue
		}
		if d := policy.Decide(p, e); d.Allow || d.Reason != policy.ByDefault {
			continue
		}
		at := locate(vars, e.Target)
		if at.own() {
			continue
		}
		// Two levels tell /Applications/A.app from /Applications/B.app, and
		// keep what a package manager installs in one place.
		at.segs = at.segs[:min(2, len(at.segs))]
		for _, proc := range s.by(e) {
			if seen[proc] == nil {
				seen[proc] = map[string]bool{}
			}
			seen[proc][at.String()] = true
		}
	}
	for proc, places := range seen {
		if len(places) >= wide {
			s.places[proc] = sortedKeys(places)
		}
	}
	return s
}

func (s Search) by(e event.Event) []string {
	if procs := s.procs[eventKey{e.Kind, e.Target, e.Verdict}]; len(procs) > 0 {
		return procs
	}
	return []string{e.Proc}
}

// Only reports a read that nothing but searches made.
func (s Search) Only(e event.Event) bool {
	return e.Kind == event.FSRead && len(s.places) > 0 &&
		!slices.ContainsFunc(s.by(e), func(proc string) bool { return s.places[proc] == nil })
}

// Programs names the programs that searched.
func (s Search) Programs() []string { return slices.Sorted(maps.Keys(s.places)) }
