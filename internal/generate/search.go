package generate

import (
	"cmp"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// wide is the number of unrelated places from which on the reads of a process
// count as a search of the disk (docs/FINDINGS.md, Q7, has the measurements).
const wide = 40

// Search tells the reads of processes that looked all over the disk, such as
// find or grep -r, from those that a task needs. It depends on what a run did
// and not on a policy, so that allowing a part does not turn the rest of a
// search into needs.
type Search struct {
	Programs []string // those that searched
	only     map[eventKey]bool
}

type process struct {
	name string
	pid  int
}

// SearchOf looks for searches in a run. A trace names only the first process
// with a given name for what several of them read, so a file that a search and
// a later process of the same name read counts for the search.
func SearchOf(t *event.Trace) Search {
	vars := variables(policy.Dirs{Home: t.Home, RealHome: t.RealHome, Workspace: t.Workspace, Tmp: t.Tmp})
	places := map[process]map[string]bool{}
	for _, r := range t.Records {
		if event.KindOf(r.RawOp) != event.FSRead || !strings.HasPrefix(r.Arg, "/") || r.Proc == "" {
			continue
		}
		at := locate(vars, r.Arg)
		if at.own() {
			continue
		}
		p := process{r.Proc, r.PID}
		if places[p] == nil {
			places[p] = map[string]bool{}
		}
		places[p][at.area()] = true
	}
	s := Search{only: map[eventKey]bool{}}
	searched := func(r event.Record) bool { return len(places[process{r.Proc, r.PID}]) >= wide }
	for p, in := range places {
		if len(in) >= wide && !slices.Contains(s.Programs, p.name) {
			s.Programs = append(s.Programs, p.name)
		}
	}
	if len(s.Programs) == 0 {
		return s
	}
	slices.Sort(s.Programs)
	part := func(of bool) []event.Event {
		records := slices.DeleteFunc(slices.Clone(t.Records), func(r event.Record) bool { return searched(r) != of })
		return (&event.Trace{Header: t.Header, Records: records}).Events()
	}
	for _, e := range part(true) {
		s.only[eventKey{e.Kind, e.Target, e.Verdict}] = e.Kind == event.FSRead
	}
	for _, e := range part(false) {
		delete(s.only, eventKey{e.Kind, e.Target, e.Verdict})
	}
	return s
}

// Only reports a read that nothing but searches made.
func (s Search) Only(e event.Event) bool { return s.only[eventKey{e.Kind, e.Target, e.Verdict}] }

// area is the place a path belongs to. Two levels tell /Applications/A.app from
// /Applications/B.app, and keep what a package manager installs in one place.
func (p place) area() string { return place{p.root, p.segs[:min(2, len(p.segs))]}.String() }

// Areas lists where paths of a run lie, each area once. Those in the home come
// first, because a task is more likely to need them.
func Areas(t *event.Trace, paths []string) []string {
	vars := variables(policy.Dirs{Home: t.Home, RealHome: t.RealHome, Workspace: t.Workspace, Tmp: t.Tmp})
	names := map[string]bool{}
	for _, path := range paths {
		names[locate(vars, path).area()] = true
	}
	return homeFirst(names)
}

func homeFirst(names map[string]bool) []string {
	list := sortedKeys(names)
	slices.SortStableFunc(list, func(a, b string) int {
		return cmp.Compare(strings.Count(a[:1], "/"), strings.Count(b[:1], "/"))
	})
	return list
}
