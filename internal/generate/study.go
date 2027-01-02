package generate

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// Input is one recorded trace. Name is only shown to the user.
type Input struct {
	Name string
	*event.Trace
}

// Thresholds decide how far a rule may reach beyond the paths that were seen.
type Thresholds struct {
	// Siblings is how many entries of a directory must be used before the
	// whole directory is granted. 0 never does that.
	Siblings int
	// Subdomains is how many names below one domain become "*.domain". 0
	// never does that.
	Subdomains int
	// StateDirs grants a program's own directory below ~/.cache,
	// ~/.local/share, and similar, once anything in it is written, and the
	// store of a package manager once anything in it is used.
	StateDirs bool
	// WholeDirs grants ${workspace} and ${tmp} as a whole. The threat model
	// lets the agent do anything there (PLAN.md §1.4).
	WholeDirs bool
}

// Settings are the three generalization settings of docs/evaluation.md §10.4.
var Settings = map[string]Thresholds{
	"tight":   {Siblings: 8, WholeDirs: true},
	"default": {Siblings: 3, Subdomains: 5, StateDirs: true, WholeDirs: true},
	"loose":   {Siblings: 2, Subdomains: 3, StateDirs: true, WholeDirs: true},
}

type Options struct {
	Thresholds
	// Canon resolves symlinks in rules, as policy.Resolver does. Nil leaves
	// them alone.
	Canon func(string) (string, []string)
	// Baseline reports the platform operations that the backend always
	// allows, so that they are not listed. Nil lists them all.
	Baseline func(op, arg string) bool
}

// access is one event of one run.
type access struct {
	event.Event
	run   int
	at    place // for paths, programs, and Unix sockets
	procs []string
	dir   bool // a program that opens nothing but directories was at it
}

type run struct {
	Input
	dirs policy.Dirs
	vars []variable
	// listened holds the loopback ports and sockets the run itself opened.
	listened map[string]bool
	// search is what programs that looked all over the disk read.
	search Search
}

// study holds the traces and what the generalization must respect in them.
type study struct {
	Options
	runs []run
	// floors holds the sensitive list for each distinct set of directories.
	floors [][]policy.FloorRule
	// bases are the policy variables of the runs, matching floors.
	bases []policy.Dirs
	// way holds the directories above each run's own ones.
	way []place
	// flatDirs are the workspace paths as programs write them in file names.
	flatDirs []string
	ceilings map[string]bool // memo
	// unstable paths look random, but no pattern for them would be safe.
	unstable map[string]bool
}

func newStudy(in []Input, o Options) *study {
	s := &study{Options: o, ceilings: map[string]bool{}, unstable: map[string]bool{}}
	for _, t := range in {
		d := policy.DirsOf(t.Trace)
		r := run{Input: t, dirs: d, vars: variables(d), listened: map[string]bool{}, search: SearchOf(t.Trace)}
		for _, e := range t.Events() {
			if e.Kind == event.NetListen {
				r.listened[e.Target] = true
			}
		}
		s.runs = append(s.runs, r)
		if slices.Contains(s.bases, d) {
			continue
		}
		s.bases = append(s.bases, d)
		s.floors = append(s.floors, policy.Floor(d, o.Canon))
		for _, v := range r.vars {
			for n := range v.segs {
				s.way = append(s.way, locate(r.vars, "/"+strings.Join(v.segs[:n], "/")))
			}
		}
		if flat := strings.Trim(punctuation.ReplaceAllString(d.Workspace, "-"), "-"); len(flat) >= 8 && !slices.Contains(s.flatDirs, flat) {
			s.flatDirs = append(s.flatDirs, flat)
		}
	}
	// The longest first, so that a workspace inside another one wins.
	slices.SortFunc(s.flatDirs, func(a, b string) int { return len(b) - len(a) })
	return s
}

// accesses lists the events of all runs with their places and processes.
func (s *study) accesses() []*access {
	var out []*access
	for i := range s.runs {
		r := &s.runs[i]
		procs, dirs := processes(r.Trace), directories(r.Trace)
		for _, e := range r.Events() {
			a := &access{Event: e, run: i, procs: procs[e.Key()], dir: dirs[e.Key()]}
			switch e.Kind {
			case event.FSRead, event.FSWrite, event.ProcExec:
				a.at = locate(r.vars, e.Target)
			case event.NetConnect, event.NetListen:
				if sock, ok := strings.CutPrefix(e.Target, "unix:"); ok {
					a.at = locate(r.vars, sock)
				}
			}
			if len(a.procs) == 0 && e.Proc != "" {
				a.procs = []string{e.Proc}
			}
			if e.Verdict == event.Allow && (e.RawOp == event.OpProxyEncryptedHello || e.RawOp == event.OpProxyHandshakeSeen) {
				// The tunnel went through, and the check found something in
				// it: the connection and the finding are answered apart.
				plain := *a
				plain.RawOp = event.OpProxyConnect
				out = append(out, &plain)
			}
			out = append(out, a)
		}
	}
	return out
}

// processes lists every process behind an event. Trace.Events keeps only the
// first one.
func processes(t *event.Trace) map[event.Key][]string {
	byProc := map[string][]event.Record{}
	for _, r := range t.Records {
		byProc[r.Proc] = append(byProc[r.Proc], r)
	}
	out := map[event.Key][]string{}
	if len(byProc) < 2 {
		return out
	}
	for proc, records := range byProc {
		part := event.Trace{Header: t.Header, Records: records}
		for _, e := range part.Events() {
			out[e.Key()] = append(out[e.Key()], proc)
		}
	}
	return out
}

// listers open or make directories, and never a file in them.
var listers = []string{"du", "fd", "find", "ls", "mkdir", "tree"}

// directories finds the events that were about a directory. The attributes that
// ls -l@ reads can be those of a file.
func directories(t *event.Trace) map[event.Key]bool {
	records := slices.DeleteFunc(slices.Clone(t.Records), func(r event.Record) bool {
		return !slices.Contains(listers, r.Proc) || r.RawOp == "file-read-xattr"
	})
	out := map[event.Key]bool{}
	for _, e := range (&event.Trace{Header: t.Header, Records: records}).Events() {
		out[e.Key()] = true
	}
	return out
}

// resolve gives a policy document its meaning in every run.
func (s *study) resolve(doc *policy.Document, extra []Proposal) ([]*policy.Policy, error) {
	doc = Add(doc, extra)
	byDirs := map[policy.Dirs]*policy.Policy{}
	out := make([]*policy.Policy, len(s.runs))
	for i, r := range s.runs {
		p := byDirs[r.dirs]
		if p == nil {
			var err error
			if p, err = (policy.Resolver{Dirs: r.dirs, Canon: s.Canon}).Resolve(doc); err != nil {
				return nil, fmt.Errorf("%s: %w", r.Name, err)
			}
			byDirs[r.dirs] = p
		}
		out[i] = p
	}
	return out, nil
}

// isCeiling reports a directory that must not be granted whole.
func (s *study) isCeiling(at place) bool {
	key := at.String()
	if known, ok := s.ceilings[key]; ok {
		return known
	}
	c := isOneOf(ceilings, at) || isOneOf(s.way, at)
	if !c && strings.Contains(at.last(), "*") && !anchored(at.last()) {
		// "~/.cache/*/**" is as wide as "~/.cache/**".
		parent, _ := at.parent()
		c = s.isCeiling(parent)
	}
	s.ceilings[key] = c
	return c
}

// onTheWay reports a directory that leads to one of a run's own directories.
func (s *study) onTheWay(at place) bool { return isOneOf(s.way, at) }

// clearOfFloor reports whether a pattern keeps away from the sensitive list in
// every run. Entries such as /**/.env lie inside every directory; there the
// floor itself holds, and only a pattern for that very name is refused.
func (s *study) clearOfFloor(at place, write bool) bool {
	for i, d := range s.bases {
		base, ok := "/", true
		if at.root != "" {
			base, ok = baseDir(d, at.root)
		}
		if !ok {
			continue
		}
		pat, err := glob.Under(base, "/"+strings.Join(at.segs, "/"))
		if err != nil {
			return false
		}
		for _, f := range s.floors[i] {
			if f.WriteOnly && !write {
				continue
			}
			if f.Path.Covers(pat) || !strings.HasPrefix(f.Path.String(), "/**/") && overlap(splitPath(pat.String()), splitPath(f.Path.String())) {
				return false
			}
		}
	}
	return true
}

func baseDir(d policy.Dirs, root string) (string, bool) {
	dir := map[string]string{workspace: d.Workspace, tmp: d.Tmp, state: d.State(), home: d.Home, realHome: d.RealHome}[root]
	return dir, dir != ""
}

// topic says what kind of answer an uncovered event needs.
type topic int

const (
	covered topic = iota
	notNeeded
	refusedButCovered
	grantable
	onFloor
	onGuarded
	closedRegistry
	ruled
	paidHost
	localName
	handshake
	encryptedHello
	directConnection
	busyPort
	address
	socket
	searched
	trustService
	platformOp
	unresolved
)

// sort puts an event under a topic, given the policy so far. Detail explains
// the decision.
func (s *study) sort(a *access, p *policy.Policy) (t topic, detail string) {
	d := policy.Decide(p, a.Event)
	switch {
	case d.Allow:
		return covered, ""
	case d.Reason == policy.NotNeeded:
		return notNeeded, ""
	case a.RawOp == event.OpProxyPaid:
		return paidHost, ""
	case a.RawOp == event.OpProxyLocal:
		return localName, ""
	case a.RawOp == event.OpProxyHandshake || a.RawOp == event.OpProxyHandshakeSeen:
		return handshake, ""
	case a.RawOp == event.OpProxyEncryptedHello:
		return encryptedHello, "list " + strings.TrimSuffix(a.Target, ":443") + " under network.encrypted_hello"
	case d.Reason == policy.NoVocabulary:
		if a.RawOp == "mach-lookup" && slices.Contains(policy.TrustServices, strings.TrimPrefix(a.Target, "mach-lookup ")) {
			return trustService, ""
		}
		if s.Baseline != nil && s.Baseline(a.RawOp, strings.TrimPrefix(strings.TrimPrefix(a.Target, a.RawOp), " ")) {
			return covered, ""
		}
		return platformOp, ""
	case d.Reason == policy.ByFloor:
		return onFloor, strings.TrimPrefix(d.Rule, "floor ")
	case d.Reason == policy.ByGuard:
		// The run's own directories may lie in a guarded place, such as a
		// workspace in ~/Documents; a rule for them names it.
		if a.at.own() || a.at.root == state {
			return grantable, ""
		}
		return onGuarded, strings.TrimPrefix(d.Rule, "guarded ")
	case d.Reason == policy.ByDeny && strings.HasPrefix(d.Rule, policy.RegistrySection+" "):
		return closedRegistry, d.Note
	case d.Reason == policy.ByDeny:
		detail = d.Rule + " (" + d.Origin.String() + ")"
		if d.Note != "" {
			detail += ": " + d.Note
		}
		return ruled, detail
	case a.Kind == event.NetConnect || a.Kind == event.NetListen:
		return s.sortNet(a), ""
	case d.Note != "" || !strings.HasPrefix(a.Target, "/"):
		return unresolved, ""
	case s.runs[a.run].search.Only(a.Event):
		return searched, ""
	}
	return grantable, ""
}

func (s *study) sortNet(a *access) topic {
	switch {
	case strings.HasPrefix(a.Target, "unix:"):
		// A socket in the run's own temp directory, or one it opened itself.
		if a.at.root == tmp || s.runs[a.run].listened[a.Target] {
			return grantable
		}
		return socket
	case strings.HasPrefix(a.Target, "direct:"):
		return directConnection
	case a.Busy:
		return busyPort
	}
	if _, ok := loopbackPort(a.Target); ok {
		return grantable
	}
	host, _, _ := cutPort(a.Target)
	if _, err := netip.ParseAddr(host); err == nil {
		return address
	}
	if _, err := policy.ParseHost(a.Target); err != nil {
		return address
	}
	return grantable
}

// loopbackPort returns the port of a target on this machine. Port 0 stands for
// "any free port".
func loopbackPort(target string) (int, bool) {
	if target == "localhost:0" {
		return 0, true
	}
	h, err := policy.ParseHost(target)
	if err != nil {
		return 0, false
	}
	return h.Loopback()
}

func cutPort(target string) (host string, port int, ok bool) {
	i := strings.LastIndexByte(target, ':')
	if i < 0 {
		return target, 0, false
	}
	port, err := strconv.Atoi(target[i+1:])
	return strings.Trim(target[:i], "[]"), port, err == nil
}
