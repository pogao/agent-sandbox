package policy

import (
	"path"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// Reason says what kind of thing decided.
type Reason string

const (
	// ByAllow and ByDeny are rules somebody wrote.
	ByAllow Reason = "allow rule"
	ByDeny  Reason = "deny rule"
	// ByFloor is the built-in sensitive list, which no rule can override.
	ByFloor Reason = "floor"
	// ByGuard is the built-in guarded list: only a rule that names the place
	// can open it, and none does.
	ByGuard Reason = "guarded"
	// NotNeeded is denied because nothing allows it, and somebody wrote down
	// that programs do without it.
	NotNeeded Reason = "not needed"
	// ByDefault means no rule covers the event: nobody has decided yet.
	ByDefault Reason = "no rule"
	// Uncontrolled events are always allowed: file metadata, and traffic to
	// the sandbox's own proxy.
	Uncontrolled Reason = "not controlled"
	// NoVocabulary marks platform events, which the policy language cannot
	// express. The backend's fixed baseline decides them.
	NoVocabulary Reason = "no vocabulary"
)

// Decision is the verdict on one event and what caused it.
type Decision struct {
	Allow  bool
	Reason Reason
	// Rule and Origin name the deciding rule, when there is one.
	Rule   string
	Origin Origin
	// Note explains a decision that the rule's text alone does not.
	Note string
	// Watched marks an allowed write to a path of filesystem.watch_write,
	// which every level of the log reports.
	Watched bool
}

// Decide is the definition of what a policy means. Deny beats allow, the floor
// beats both, and what nothing allows is denied. A guarded place opens only to
// an allow that names it.
func Decide(p *Policy, e event.Event) Decision {
	switch e.Kind {
	case event.FSMeta, event.Plumbing:
		return Decision{Allow: true, Reason: Uncontrolled}
	case event.FSRead, event.FSWrite:
		d := p.decideFile(e)
		d.Watched = d.Allow && e.Kind == event.FSWrite && p.Watches(e.Target)
		return d
	case event.ProcExec:
		return p.decideExec(e)
	case event.NetConnect, event.NetListen:
		return p.decideNet(e)
	}
	if name, ok := strings.CutPrefix(e.Target, "mach-lookup "); ok {
		named := func(r Rule) bool { return r.Text == name }
		if i := slices.IndexFunc(p.MachLookup, named); i >= 0 {
			return by(ByAllow, p.MachLookup[i])
		}
		if i := slices.IndexFunc(p.MachNotNeeded, named); i >= 0 {
			return by(NotNeeded, p.MachNotNeeded[i])
		}
	}
	return Decision{Reason: NoVocabulary}
}

func by(reason Reason, r Rule) Decision {
	return Decision{Allow: reason == ByAllow, Reason: reason, Rule: r.String(), Origin: r.Origin}
}

func firstPath(rules []Rule, path glob.Path) (Rule, bool) {
	for i := range rules {
		if rules[i].Path.MatchPath(path) {
			return rules[i], true
		}
	}
	return Rule{}, false
}

func (p *Policy) decideFile(e event.Event) Decision {
	if path.Clean(e.Target) != e.Target {
		return Decision{Reason: ByDefault, Note: "the path is not resolved, so no rule can be applied to it"}
	}
	path := glob.NewPath(e.Target)
	write := e.Kind == event.FSWrite
	if f, ok := firstFloor(p.Floor, path, write); ok {
		return by(ByFloor, f.Rule)
	}
	if r, ok := firstPath(p.Deny, path); ok {
		return by(ByDeny, r)
	}
	if write {
		if r, ok := firstPath(p.DenyWrite, path); ok {
			return by(ByDeny, r)
		}
		if r, ok := firstPath(p.Protected, path); ok {
			d := by(ByDeny, r)
			switch r.Section {
			case "policy file":
				d.Note = "a run cannot change its own policy"
			case "run output":
				d.Note = "a run cannot change its own record"
			case "submodule", "hooks":
				d.Note = "git runs the hooks in this directory, also outside the sandbox"
			case "program":
				d.Note = "a run cannot change the program that sandboxes it"
			case "worktree":
				d.Note = "git takes its settings, and the way to the repository, from these files, also outside the sandbox"
			default:
				d.Note = "replacing this symlink would change what a denied path leads to"
			}
			return d
		}
		// Only removing or renaming a parent matters; creating or changing
		// one does not move what is below it.
		if e.RawOp == event.OpUnlink {
			if r, ok := firstPath(p.Pinned, path); ok {
				d := by(ByDeny, r)
				d.Note = "renaming or deleting this directory would move a denied path"
				return d
			}
		}
	}
	hidden := p.HiddenHome != nil && p.HiddenHome.Path.MatchPath(path)
	guards := p.guards(path, write)
	grants := func(rules []Rule) (Rule, bool) {
		for i := range rules {
			if (!hidden || rules[i].ReachesHiddenHome()) && rules[i].Path.MatchPath(path) && p.namesAll(rules[i], guards) {
				return rules[i], true
			}
		}
		return Rule{}, false
	}
	if r, ok := grants(p.Write); ok {
		return by(ByAllow, r)
	}
	if !write {
		if r, ok := grants(p.Read); ok {
			return by(ByAllow, r)
		}
	}
	if !hidden {
		if r, ok := p.Leads(e); ok && p.namesAll(r, guards) {
			d := by(ByAllow, r)
			d.Note = "a directory that leads to what this rule covers can be listed, and created if it may be written"
			return d
		}
	}
	r, ok := firstPath(p.NotNeeded, path)
	if !ok && write && e.RawOp == event.OpCreate {
		r, ok = firstPath(p.SpareDirs, path)
	}
	if ok {
		return by(NotNeeded, r)
	}
	if len(guards) > 0 {
		g := guards[len(guards)-1]
		if g.Exact {
			d := by(ByDeny, g.Rule)
			d.Note = "other programs act on this file later; a write rule that names it exactly, with no wildcard, opens it and nothing else, such as " + p.Dirs.Short(e.Target) + " in an --overlay"
			return d
		}
		d := by(ByGuard, g.Rule)
		d.Note = "on the built-in guarded list (" + g.What + "): a wider rule does not open it, only one that names it, such as " + g.Text
		return d
	}
	if hidden {
		d := by(ByDeny, *p.HiddenHome)
		d.Note = "the real home is hidden from a run with a throwaway one; only a rule written with ${realhome} reaches it"
		return d
	}
	return Decision{Reason: ByDefault}
}

// Watches reports whether a write to a path is reported at every level of the
// log: a pattern of filesystem.watch_write covers it, and it does not lie in a
// directory of Unwatched. The compiler gives the same test to the kernel.
func (p *Policy) Watches(target string) bool {
	if len(p.Watch) == 0 {
		return false
	}
	folded := glob.Fold(target)
	for _, dir := range Unwatched {
		if strings.Contains(folded, "/"+dir+"/") {
			return false
		}
	}
	_, ok := firstPath(p.Watch, glob.NewPath(target))
	return ok
}

// Unwatched directories are managed by programs that write the names of
// filesystem.watch_write there in ordinary work, and their contents run or
// take effect as a whole: git writes HEAD on every commit, and npm a
// package.json for every package it installs.
var Unwatched = []string{".git", "node_modules"}

// Short writes a path the way a policy would, with the run's own directories
// as variables.
func (d Dirs) Short(target string) string {
	for _, v := range []struct{ dir, name string }{{d.Workspace, "${workspace}"}, {d.Tmp, "${tmp}"}, {d.State(), "${state}"}, {d.Home, "~"}, {d.RealHome, "${realhome}"}} {
		if v.dir == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(target, v.dir); ok && (rest == "" || rest[0] == '/') {
			return v.name + rest
		}
	}
	return target
}

// guards returns the guarded places that hold a path, for the given access,
// outermost first.
func (p *Policy) guards(path glob.Path, write bool) []FloorRule {
	var out []FloorRule
	for _, g := range p.Guarded {
		if (write || !g.WriteOnly) && g.Path.MatchPath(path) {
			out = append(out, g)
		}
	}
	return out
}

func (p *Policy) namesAll(r Rule, guards []FloorRule) bool {
	for _, g := range guards {
		if !p.Names(r, g) {
			return false
		}
	}
	return true
}

// Leads returns the rule that lets a run list or create a directory on the way
// to what the rule covers.
func (p *Policy) Leads(e event.Event) (Rule, bool) {
	switch {
	case e.Kind == event.FSRead:
		return firstPath(p.ListDirs, glob.NewPath(e.Target))
	case e.Kind == event.FSWrite && e.RawOp == event.OpCreate:
		return firstPath(p.MakeDirs, glob.NewPath(e.Target))
	}
	return Rule{}, false
}

// ReachesHiddenHome reports whether a file rule applies inside the real home
// of a run that has a throwaway one.
func (r Rule) ReachesHiddenHome() bool {
	return strings.HasPrefix(r.Text, "${") || strings.HasPrefix(r.Text, "~")
}

func (p *Policy) decideExec(e event.Event) Decision {
	path := glob.NewPath(e.Target)
	if r, ok := firstPath(p.ExecDeny, path); ok {
		return by(ByDeny, r)
	}
	if r, ok := firstPath(p.ExecAllow, path); ok {
		return by(ByAllow, r)
	}
	if p.ExecDefaultAllow {
		return Decision{Allow: true, Reason: ByAllow, Rule: "exec.default allow"}
	}
	return Decision{Reason: ByDefault}
}

func (p *Policy) decideNet(e event.Event) Decision {
	switch e.RawOp {
	case event.OpProxyPaid:
		return Decision{Reason: ByFloor, Rule: "floor paid model providers", Origin: Origin{File: "built-in cost guard"}}
	case event.OpProxyLocal:
		return Decision{Reason: ByDefault, Note: "this name leads to this machine or the local network; list the address itself if that is meant"}
	case event.OpProxyEncryptedHello:
		if !p.EncryptedHelloTarget(e.Target) {
			return Decision{Reason: ByDefault, Note: "the client sent an encrypted client hello, whose server name the proxy cannot read; if the task needs it, list the host under network.encrypted_hello, which lets a client reach any site that the same front serves"}
		}
		// A host of the list is decided as any tunnel to it.
	case event.OpProxyHandshake, event.OpProxyHandshakeSeen:
		return Decision{Reason: ByFloor, Rule: "floor a tunnel carries what its host name says", Origin: Origin{File: "built-in handshake check"},
			Note: "the TLS handshake named another host, named none, or was not TLS; allow the other host by name, or list a host whose port 443 carries something other than TLS under network.not_tls"}
	}
	if path, ok := strings.CutPrefix(e.Target, "unix:"); ok {
		if r, ok := firstPath(p.Sockets, glob.NewPath(path)); ok {
			return by(ByFloor, r)
		}
	}
	for _, r := range p.NetDeny {
		if r.Host.Match(e.Target, e.Busy) {
			d := by(ByDeny, r)
			if r.Section == RegistrySection {
				d.Note = p.Packages.closedNote(r.Text)
			}
			return d
		}
	}
	for _, r := range p.NetAllow {
		if r.ConnectOnly() && e.Kind == event.NetListen && r.Host.Match(e.Target, e.Busy) {
			d := by(ByDeny, r)
			d.Note = "the package proxy's port: the run may connect to it but not listen on it, whatever else allows that; a run in the proxy's place could serve packages to every program that uses it"
			return d
		}
	}
	for _, r := range p.NetAllow {
		if r.Host.Match(e.Target, e.Busy) {
			d := by(ByAllow, r)
			if r.ConnectOnly() {
				d.Note = "the package proxy: the run may connect to it, but not listen on its port"
			}
			return d
		}
	}
	d := Decision{Reason: ByDefault}
	switch {
	case strings.HasPrefix(e.Target, "direct:"):
		d.Note = "a direct connection; only the proxy can reach other machines, so this client ignores the proxy settings"
	case e.Busy:
		d.Note = "another program is using this port, so localhost:* does not cover it"
	}
	return d
}

// AnyLoopback reports whether the policy opens every port that the run opens
// itself, so that the ports of other programs must be known.
func (p *Policy) AnyLoopback() bool {
	return slices.ContainsFunc(p.NetAllow, func(r Rule) bool { port, ok := r.Host.Loopback(); return ok && port == 0 })
}

// AllowRules lists the rules that grant something, in file order.
func (p *Policy) AllowRules() []Rule {
	var out []Rule
	for _, l := range [][]Rule{p.Read, p.Write, p.NetAllow, p.ExecAllow, p.MachLookup} {
		out = append(out, l...)
	}
	return out
}

// Grants reports whether an allow rule covers the event, ignoring denies. The
// caller, who has many rules to ask, prepares the path of the event's target.
func (r Rule) Grants(e event.Event, target glob.Path) bool {
	switch r.Section {
	case "filesystem.read":
		return e.Kind == event.FSRead && r.Path.MatchPath(target)
	case "filesystem.write":
		return (e.Kind == event.FSRead || e.Kind == event.FSWrite) && r.Path.MatchPath(target)
	case "exec.allow":
		return e.Kind == event.ProcExec && r.Path.MatchPath(target)
	case "network.allow":
		return (e.Kind == event.NetConnect || e.Kind == event.NetListen) && r.Host.Match(e.Target, e.Busy)
	case "platform.macos.mach_lookup":
		return e.Kind == event.Platform && e.Target == "mach-lookup "+r.Text
	}
	if r.ConnectOnly() {
		return e.Kind == event.NetConnect && r.Host.Match(e.Target, e.Busy)
	}
	return false
}
