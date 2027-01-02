// Package policy loads policy files and defines what they mean. Decide is the
// single definition: the Seatbelt compiler is tested against it, and every
// offline command is built on it.
package policy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// Dirs gives the policy variables their values for one run. All paths are
// absolute and symlink-resolved.
type Dirs struct {
	// Home is what "~" means. RealHome is the account's home directory,
	// ${realhome}. They differ when the run uses a throwaway home.
	Home      string
	RealHome  string
	Workspace string
	Tmp       string
}

// DirsOf returns the directories that a recorded run had.
func DirsOf(t *event.Trace) Dirs {
	return Dirs{Home: t.Home, RealHome: t.RealHome, Workspace: t.Workspace, Tmp: t.Tmp}
}

// State is ${state}, a directory for the caches of the workspace's sandboxed
// runs. Programs outside the sandbox do not use it, so what a run leaves there
// reaches only the next run. It lies in Home, so a throwaway one takes it along.
func (d Dirs) State() string {
	if d.Home == "" || d.Workspace == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(d.Workspace))
	return fmt.Sprintf("%s/Library/Caches/asbx/%s-%x", d.Home, path.Base(d.Workspace), sum[:6])
}

func (d Dirs) variables() map[string]string {
	return map[string]string{"workspace": d.Workspace, "tmp": d.Tmp, "state": d.State(), "realhome": d.RealHome}
}

const variableNames = "~, ${workspace}, ${tmp}, ${state}, or ${realhome}"

// Rule is one entry of a policy list, resolved for a run.
type Rule struct {
	Section string // "filesystem.read", "network.allow", ...
	Text    string // as written
	Origin  Origin
	Path    glob.Pattern // for filesystem and exec rules
	Host    HostPattern  // for network rules
}

func (r Rule) String() string { return r.Section + " " + r.Text }

// Rules lists every rule that somebody wrote, section by section.
func (p *Policy) Rules() []Rule {
	return slices.Concat(p.Read, p.Write, p.Deny, p.DenyWrite, p.GuardWrite, p.Watch, p.NotNeeded, p.NetAllow, p.NetDeny, p.NotTLS, p.EncryptedHello, p.ExecAllow, p.ExecDeny, p.MachLookup, p.MachNotNeeded)
}

// FloorRule is an entry of the built-in sensitive list.
type FloorRule struct {
	Rule
	// WriteOnly entries may be read; the rest are denied entirely.
	WriteOnly bool
	// What says what the places of a guarded entry hold.
	What string
	// Exact places open only to a rule that names one path, with no
	// wildcard: that path opens and nothing else does (filesystem.guard_write).
	Exact bool
}

// Policy is a fully resolved policy: what Decide and the backends consume.
type Policy struct {
	Description string
	Dirs        Dirs

	Read, Write, Deny []Rule
	// DenyWrite paths may be read but not changed.
	DenyWrite []Rule
	// GuardWrite paths may be read, and changed only where a write rule names
	// one path exactly. Each is also a place of Guarded, with Exact set.
	GuardWrite []Rule
	// Watch paths may be written as the other rules say. Other programs act
	// on them later, so every allowed write to one is reported, at every level
	// of the log; see Watches.
	Watch []Rule
	// NotNeeded paths and MachNotNeeded services are asked for by programs that
	// do without them. They stay denied, unless a rule allows them.
	NotNeeded, MachNotNeeded []Rule
	// ListDirs are the directories that lead to a path of Read or Write, and
	// MakeDirs those that lead to a path of Write. A rule is no use without
	// them: agents list the directories above a file, and create the missing
	// ones. Neither reaches anything else in those directories. SpareDirs lead
	// to a path of NotNeeded; no run needs to create them either.
	ListDirs, MakeDirs, SpareDirs []Rule
	// Protected paths cannot be written: the policy files in use, and every
	// symlink on the way to them or to a denied path.
	Protected []Rule
	// HiddenHome is the real home of a run with a throwaway one. Only rules
	// written with ${realhome}, ${workspace}, or ${tmp} reach into it.
	HiddenHome *Rule
	Floor      []FloorRule
	// Guarded places open only to a rule that names them; see Names. A place
	// comes after every place that holds it.
	Guarded []FloorRule
	// Sockets are the control sockets no rule can open: ControlSockets, and
	// those the owner's environment names.
	Sockets []Rule
	// Pinned paths are directories above a denied path. Renaming or deleting
	// one would move the denied path out from under its rule.
	Pinned []Rule

	// NetAllow and NetDeny end with the rules of the package proxy, if there
	// is one: ConnectOnly allows, and denies in RegistrySection.
	NetAllow, NetDeny []Rule
	Packages          *Packages
	// NotTLS hosts may carry something other than TLS on port 443. Every
	// other tunnel to port 443 of a host name must begin with a TLS
	// handshake that names that host; the proxy checks it.
	NotTLS []Rule
	// EncryptedHello hosts may send an encrypted client hello (ECH) on port
	// 443, whose outer server name must still be the host. The proxy refuses
	// one to any other host, since it cannot read the name inside.
	EncryptedHello []Rule

	ExecDefaultAllow    bool
	ExecAllow, ExecDeny []Rule

	EnvPass []string // names; a trailing "*" matches any suffix
	EnvSet  []EnvVar

	ThrowawayHome bool
	CopyIn        []string // absolute source paths in the real home

	MachLookup []Rule
	RawSBPL    []Text
}

// EnvVar is a variable the policy sets.
type EnvVar struct{ Name, Value string }

// Resolver holds what is needed to turn a document into a policy.
type Resolver struct {
	Dirs Dirs
	// Canon resolves a path; see the function of that name. Nil leaves paths
	// alone, which is right for traces from another machine.
	Canon func(string) (real string, links []string)
}

// Resolve expands variables, parses every pattern, and adds the floor. It
// reports all problems at once.
func (rv Resolver) Resolve(d *Document) (*Policy, error) {
	if rv.Canon == nil {
		rv.Canon = func(p string) (string, []string) { return p, nil }
	}
	if err := checkDirs(rv.Dirs); err != nil {
		return nil, err
	}
	r := resolver{Resolver: rv}
	p := &Policy{
		Description: d.Description, Dirs: rv.Dirs,
		Read:             r.paths("filesystem.read", d.Read, false),
		Write:            r.paths("filesystem.write", d.Write, false),
		Deny:             r.paths("filesystem.deny", d.Deny, true),
		DenyWrite:        r.paths("filesystem.deny_write", d.DenyWrite, true),
		GuardWrite:       r.paths("filesystem.guard_write", d.GuardWrite, true),
		Watch:            r.paths("filesystem.watch_write", d.WatchWrite, false),
		NotNeeded:        r.paths("filesystem.not_needed", d.NotNeeded, false),
		NetAllow:         r.hosts("network.allow", d.NetAllow),
		NetDeny:          r.hosts("network.deny", d.NetDeny),
		NotTLS:           r.singleHosts("network.not_tls", d.NetNotTLS, false, "whose port 443 carries something other than TLS, as in ssh.github.com; no wildcard, address, or other port, where the proxy does not require TLS anyway"),
		EncryptedHello:   r.singleHosts("network.encrypted_hello", d.NetEncryptedHello, true, "with its port if that is not 443, to which a client may send an encrypted client hello, as in www.example.com; no wildcard or address, since each entry opens every site that the same front serves"),
		ExecDefaultAllow: d.ExecDefault.Value == "allow",
		ExecAllow:        r.paths("exec.allow", d.ExecAllow, false),
		ExecDeny:         r.paths("exec.deny", d.ExecDeny, true),
		ThrowawayHome:    d.HomeMode.Value == "throwaway",
		MachLookup:       services("platform.macos.mach_lookup", d.MachLookup),
		MachNotNeeded:    services("platform.macos.not_needed", d.MachNotNeeded),
		RawSBPL:          d.RawSBPL,
	}
	r.packages(d, p)
	for _, raw := range d.RawSBPL {
		if m := rawForbidden.FindString(raw.Value); m != "" {
			r.fail(raw.Origin, "raw_sbpl may not contain %q: files, network, and exec have their own sections, and no policy lets a run start or control programs outside the sandbox", m)
		}
	}
	p.ListDirs = dedupe(append(leading(p.Read), leading(p.Write)...))
	p.MakeDirs = dedupe(leading(p.Write))
	p.SpareDirs = dedupe(leading(p.NotNeeded))
	for _, e := range d.EnvPass {
		if !validEnvName(strings.TrimSuffix(e.Value, "*")) {
			r.fail(e.Origin, "%q is not a variable name (a trailing * is allowed, as in LC_*)", e.Value)
		}
		p.EnvPass = append(p.EnvPass, e.Value)
	}
	for _, s := range d.EnvSet {
		if !validEnvName(s.Name.Value) {
			r.fail(s.Name.Origin, "%q is not a variable name", s.Name.Value)
		}
		p.EnvSet = append(p.EnvSet, EnvVar{s.Name.Value, r.value(s.Value)})
	}
	for _, c := range d.CopyIn {
		p.CopyIn = append(p.CopyIn, r.copyIn(c))
	}
	for _, f := range d.Files {
		pat, err := glob.Under(f, "")
		if err != nil {
			return nil, fmt.Errorf("policy file %s: %w", f, err)
		}
		rule := Rule{Section: "policy file", Text: f, Origin: Origin{File: f}}
		real, links := canonPattern(pat, rv.Canon)
		p.Protected = append(p.Protected, rule.at(append(links, real)...)...)
	}
	p.Protected = append(p.Protected, r.links...)
	var links, guardLinks []Rule
	p.Floor, links = floor(rv.Dirs, rv.Canon)
	p.Guarded, guardLinks = guarded(rv.Dirs, rv.Canon)
	links = append(links, guardLinks...)
	for _, text := range ControlSockets {
		for _, pat := range Places(homesOf(rv.Dirs), text) {
			real, _ := canonPattern(pat, rv.Canon)
			p.Sockets = append(p.Sockets, Rule{Section: "floor", Text: text, Origin: Origin{File: "built-in list of control sockets"}, Path: real})
		}
	}
	if err := checkWorkspace(rv.Dirs, p.Floor, p.Guarded); err != nil {
		return nil, err
	}
	// After every built-in place: Seatbelt lets the last rule win, and a rule
	// that names a path exactly names every place that holds it, so the
	// profile agrees with Decide whichever of these comes first.
	for _, g := range p.GuardWrite {
		p.Guarded = append(p.Guarded, FloorRule{Rule: g, WriteOnly: true, Exact: true, What: RunLater})
	}
	p.Protected = dedupe(append(p.Protected, links...))
	if p.ThrowawayHome && rv.Dirs.RealHome != rv.Dirs.Home {
		pat, err := glob.Under(rv.Dirs.RealHome, "/**")
		if err != nil {
			return nil, err
		}
		p.HiddenHome = &Rule{Section: "home.mode", Text: d.HomeMode.Value, Origin: d.HomeMode.Origin, Path: pat}
	}
	for _, rule := range slices.Concat(p.Deny, p.DenyWrite) {
		p.Pinned = append(p.Pinned, pin(rule)...)
	}
	for _, f := range slices.Concat(p.Floor, p.Guarded) {
		p.Pinned = append(p.Pinned, pin(f.Rule)...)
	}
	for _, rule := range p.Protected {
		p.Pinned = append(p.Pinned, pin(rule)...)
	}
	p.Pinned = dedupe(p.Pinned)
	return p, errors.Join(r.errs...)
}

// checkDirs refuses directories that would make a rule mean too much, such as
// a workspace that contains a home, or too little, such as a missing home.
func checkDirs(d Dirs) error {
	for _, home := range []string{d.Home, d.RealHome} {
		if home == "" {
			return errors.New("the home directory is unknown, so the built-in sensitive list cannot protect it")
		}
		if d.Workspace != "" && within(home, d.Workspace) {
			return fmt.Errorf("workspace %s contains the home directory %s; run from a project directory instead", d.Workspace, home)
		}
	}
	if d.Tmp != "" && within(d.RealHome, d.Tmp) { // a throwaway home may lie there
		return fmt.Errorf("temporary directory %s contains the home directory %s; set TMPDIR to a directory of its own", d.Tmp, d.RealHome)
	}
	for _, dir := range []string{d.Home, d.RealHome, d.Workspace, d.Tmp} {
		if dir == "" {
			continue
		}
		if _, err := glob.Under(dir, ""); err != nil {
			return fmt.Errorf("directory %q: %w", dir, err)
		}
	}
	return nil
}

// within reports whether path is dir or lies below it.
func within(path, dir string) bool {
	path, dir = glob.Fold(path), strings.TrimSuffix(glob.Fold(dir), "/")
	return path == dir || strings.HasPrefix(path, dir+"/")
}

// Protect adds a path that the run may read but not change.
func (p *Policy) Protect(r Rule) {
	p.Protected = append(p.Protected, r)
	p.Pinned = append(p.Pinned, pin(r)...)
}

// Hide adds a path to the sensitive list of this run.
func (p *Policy) Hide(r Rule) {
	p.Floor = append(p.Floor, FloorRule{Rule: r})
	p.Pinned = append(p.Pinned, pin(r)...)
}

// HideSocket adds a control socket that no rule can open in this run.
func (p *Policy) HideSocket(r Rule) {
	p.Sockets = append(p.Sockets, r)
}

// Grant adds rules that the run works out when it starts, such as the git
// directories of a worktree, with the directories that lead to them.
func (p *Policy) Grant(write bool, rules ...Rule) {
	if write {
		p.Write = append(p.Write, rules...)
		p.MakeDirs = dedupe(append(p.MakeDirs, leading(rules)...))
	} else {
		p.Read = append(p.Read, rules...)
	}
	p.ListDirs = dedupe(append(p.ListDirs, leading(rules)...))
}

func pin(rule Rule) []Rule {
	var out []Rule
	for _, a := range rule.Path.Ancestors() {
		out = append(out, rule.at(a)...)
	}
	return out
}

// leading lists the directories that lead to what the rules cover, as far as
// the rules name them.
func leading(rules []Rule) []Rule {
	var out []Rule
	for _, r := range rules {
		for _, a := range r.Path.Ancestors() {
			if a.Literal() {
				out = append(out, r.at(a)...)
			}
		}
	}
	return out
}

func dedupe(rules []Rule) []Rule {
	seen := map[string]bool{}
	var out []Rule
	for _, r := range rules {
		if k := glob.Fold(r.Path.String()); !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out
}

// rawForbidden finds operations raw_sbpl may not mention. The first have words
// in the policy language, and a narrower raw rule could slip past the denies.
// The last would lead out of the sandbox.
var rawForbidden = regexp.MustCompile(`\b(file|network|process-exec|import|default|debug|trace|lsopen|appleevent-send|job-creation|signal)\b`)

type resolver struct {
	Resolver
	errs []error
	// links are the symlinks on the way to denied paths.
	links []Rule
}

// at returns copies of the rule for other paths.
func (r Rule) at(paths ...glob.Pattern) []Rule {
	out := make([]Rule, len(paths))
	for i, p := range paths {
		out[i] = r
		out[i].Path = p
	}
	return out
}

func (r *resolver) fail(o Origin, format string, args ...any) {
	r.errs = append(r.errs, &Error{o, fmt.Sprintf(format, args...)})
}

// split expands the variable a path starts with. The base is literal, the rest
// may hold wildcards.
func (r *resolver) split(t Text) (base, rest string, ok bool) {
	s := t.Value
	switch {
	case s == "~" || strings.HasPrefix(s, "~/"):
		base, rest = r.Dirs.Home, s[1:]
	case strings.HasPrefix(s, "~"):
		r.fail(t.Origin, "%q: only ~ itself is understood, not another user's home", s)
		return "", "", false
	case strings.HasPrefix(s, "${"):
		name, after, closed := strings.Cut(s[2:], "}")
		val, known := r.Dirs.variables()[name]
		if !closed || !known {
			r.fail(t.Origin, "%q uses an unknown variable; use "+variableNames, s)
			return "", "", false
		}
		if after != "" && !strings.HasPrefix(after, "/") {
			r.fail(t.Origin, `%q needs a "/" after ${%s}`, s, name)
			return "", "", false
		}
		base, rest = val, after
	case strings.HasPrefix(s, "/"):
		base, rest = "/", s
	default:
		r.fail(t.Origin, `%q is a relative path; start it with "/", "~/", or ${workspace}/`, s)
		return "", "", false
	}
	if strings.Contains(rest, "${") {
		r.fail(t.Origin, "%q: a variable can appear only at the start", s)
		return "", "", false
	}
	if rest == "/" && s != "/" {
		r.fail(t.Origin, `%q ends in "/"; write %s** for everything under it, or drop the slash for the directory alone`, s, s)
		return "", "", false
	}
	if base == "" {
		r.fail(t.Origin, "%q: this run has no value for that variable", s)
		return "", "", false
	}
	return base, rest, true
}

func (r *resolver) paths(section string, list []Text, deny bool) []Rule {
	var out []Rule
	for _, t := range list {
		base, rest, ok := r.split(t)
		if !ok {
			continue
		}
		pat, err := glob.Under(base, rest)
		if err != nil {
			r.fail(t.Origin, "%q: %v", t.Value, err)
			continue
		}
		rule := Rule{Section: section, Text: t.Value, Origin: t.Origin}
		real, links := canonPattern(pat, r.Canon)
		out = append(out, rule.at(real)...)
		if deny {
			r.links = append(r.links, rule.at(links...)...)
		}
	}
	return out
}

// canonPattern resolves the literal part of a pattern. links name the symlinks
// on the way there.
func canonPattern(p glob.Pattern, canon func(string) (string, []string)) (real glob.Pattern, links []glob.Pattern) {
	dir, chain := canon(p.Dir())
	real = p
	if q, err := p.Rebase(dir); err == nil {
		real = q
	}
	for _, l := range chain {
		if q, err := glob.Under(l, ""); err == nil {
			links = append(links, q)
		}
	}
	return real, links
}

func services(section string, list []Text) []Rule {
	var out []Rule
	for _, t := range list {
		out = append(out, Rule{Section: section, Text: t.Value, Origin: t.Origin})
	}
	return out
}

func (r *resolver) hosts(section string, list []Text) []Rule {
	var out []Rule
	for _, t := range list {
		if rest, ok := strings.CutPrefix(t.Value, "unix:"); ok {
			for _, p := range r.paths(section, []Text{{rest, t.Origin}}, section == "network.deny") {
				p.Text, p.Host = t.Value, HostPattern{unix: p.Path, isUnix: true}
				p.Path = glob.Pattern{}
				out = append(out, p)
			}
			continue
		}
		h, err := ParseHost(t.Value)
		if err != nil {
			r.fail(t.Origin, "%q: %v", t.Value, err)
			continue
		}
		out = append(out, Rule{Section: section, Text: t.Value, Origin: t.Origin, Host: h})
	}
	return out
}

// singleHosts resolves network.not_tls and network.encrypted_hello: host
// names, each alone, as the proxy compares them with the host of a tunnel.
// Only otherPorts lets an entry name a port other than 443, or localhost with
// its port. what says what an entry names.
func (r *resolver) singleHosts(section string, list []Text, otherPorts bool, what string) []Rule {
	var out []Rule
	for _, t := range list {
		h, err := ParseHost(t.Value)
		switch {
		case err != nil:
			r.fail(t.Origin, "%q: %v", t.Value, err)
		case h.host == "*" || strings.HasPrefix(h.host, ".") || isAddr(h.host) || h.port == 0 || !otherPorts && (h.port != defaultPort || h.host == "localhost"):
			r.fail(t.Origin, "%q: %s names one host name, %s", t.Value, section, what)
		default:
			out = append(out, Rule{Section: section, Text: t.Value, Origin: t.Origin, Host: h})
		}
	}
	return out
}

func isAddr(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

// NotTLSHost reports whether network.not_tls lists a host, written as the
// proxy writes it: lower case, without a trailing dot.
func (p *Policy) NotTLSHost(host string) bool {
	return slices.ContainsFunc(p.NotTLS, func(r Rule) bool { return r.Host.host == canonHost(host) })
}

// EncryptedHelloTarget reports whether network.encrypted_hello lists the
// host and port of a tunnel, "host:port".
func (p *Policy) EncryptedHelloTarget(target string) bool {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(p.EncryptedHello, func(r Rule) bool {
		return r.Host.host == canonHost(host) && strconv.Itoa(r.Host.port) == port
	})
}

// value expands variables inside an env.set value, where they may appear
// anywhere.
func (r *resolver) value(t Text) string {
	var pairs []string
	for name, dir := range r.Dirs.variables() {
		pairs = append(pairs, "${"+name+"}", dir)
	}
	v := strings.NewReplacer(pairs...).Replace(t.Value)
	if v == "~" || strings.HasPrefix(v, "~/") {
		v = r.Dirs.Home + v[1:]
	}
	if strings.Contains(v, "${") {
		r.fail(t.Origin, "%q uses an unknown variable; use "+variableNames, t.Value)
	}
	return v
}

// copyIn resolves a home.copy_in entry to a path in the real home.
func (r *resolver) copyIn(t Text) string {
	rest, ok := strings.CutPrefix(t.Value, "~/")
	if !ok || strings.ContainsAny(rest, "*") || strings.Contains(rest, "..") {
		r.fail(t.Origin, "%q: copy_in entries name one file or directory in the home, as in ~/.gitconfig", t.Value)
		return ""
	}
	return path.Join(r.Dirs.RealHome, rest)
}

func validEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		if c != '_' && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
