// Package lint measures how much a policy gives away, and checks operations
// that no policy may allow (invariants.go).
//
// The three severities rank risk, so that errors plus warnings are a measure
// of breadth and notes are not:
//
//	error    gives up a protection the sandbox exists for (PLAN.md §1.4)
//	warning  reaches more than one task needs, or leaves a way around a rule
//	info     adds no reach: a rule that does nothing, or a fact to count
//
// A grant that covers another one never gets a lower severity, so a looser
// policy cannot look tighter.
package lint

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

type Severity int

const (
	None Severity = iota
	Info
	Warning
	Error
)

func (s Severity) String() string { return [...]string{"none", "info", "warning", "error"}[s] }

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// The names of the checks.
const (
	AnyHost       = "any-host"       // a bare "*", or a whole top-level domain
	WildcardHost  = "wildcard-host"  // *.suffix
	Address       = "address"        // an IP literal
	ControlSocket = "control-socket" // a socket that acts for its caller outside the sandbox
	BroadPath     = "broad-path"     // a place that many programs or projects share
	RunsLater     = "runs-later"     // a write to what later runs outside the sandbox
	Credentials   = "credentials"    // a token file that the floor leaves to the author
	SecretEnv     = "secret-env"     // env.pass of a variable that likely holds a secret
	MovableDeny   = "movable-deny"   // a deny that renaming a directory gets around
	Platform      = "platform"       // any use of the platform section
	RealHome      = "real-home"      // ${realhome} in a policy with a throwaway home
	NeverApplies  = "never-applies"  // an allow that is denied entirely
	PartlyBlocked = "partly-blocked" // an allow that the floor cuts into
	Redundant     = "redundant"      // an allow that another one covers
)

// Finding is one thing to act on or to count.
type Finding struct {
	Severity Severity
	Check    string
	Rule     string // the policy rule, as in "filesystem.write ~/**"
	Origin   policy.Origin
	Message  string // what the rule reaches, and how to narrow it
}

// Lint returns the findings about a policy, worst first. doc is the document p
// was resolved from; it knows where env.pass entries were written.
//
// Symlinks are not followed, whatever p was resolved with, so the same policy
// text gets the same findings on every machine.
func Lint(p *policy.Policy, doc *policy.Document) []Finding {
	l := newLinter(p)
	var out []Finding
	for i, r := range l.allow {
		inPreset := isPreset(r.Origin)
		if msg := l.neverApplies(r); msg != "" {
			if !inPreset {
				out = append(out, finding(Info, NeverApplies, r, msg))
			}
			continue
		}
		out = append(out, l.risks(r)...)
		// The reader cannot edit a preset.
		if inPreset {
			continue
		}
		if msg := l.partlyBlocked(r); msg != "" {
			out = append(out, finding(Info, PartlyBlocked, r, msg))
		}
		if msg := l.redundant(i); msg != "" {
			out = append(out, finding(Info, Redundant, r, msg))
		}
	}
	for _, r := range slices.Concat(l.p.Deny, l.p.DenyWrite) {
		if msg := l.movable(r); msg != "" {
			out = append(out, finding(Warning, MovableDeny, r, msg))
		}
	}
	for _, e := range doc.EnvPass {
		if why := secretVariable(e.Value); why != "" {
			out = append(out, Finding{Warning, SecretEnv, "env.pass " + e.Value, e.Origin,
				why + ". The agent can send it to every host the policy allows. Name only variables that the task fails without."})
		}
	}
	for _, raw := range l.p.RawSBPL {
		out = append(out, rawFinding(raw))
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	return out
}

// SeverityOf grades what one allow rule reaches under a policy, which need not
// contain it. None means nothing to look at.
func SeverityOf(p *policy.Policy, r policy.Rule) Severity { return worst(Risks(p, r)) }

func worst(findings []Finding) Severity {
	s := None
	for _, f := range findings {
		s = max(s, f.Severity)
	}
	return s
}

// Risks returns the findings about what one allow rule reaches. It leaves out
// whether the rule is redundant or blocked.
func Risks(p *policy.Policy, r policy.Rule) []Finding {
	l := newLinter(p)
	return l.risks(lexical(p.Dirs, r))
}

// Reach counts the events that the policy allows. The policy must have been
// resolved with the directories of the trace they come from.
func Reach(p *policy.Policy, sample []event.Event) int {
	n := 0
	for _, e := range sample {
		if policy.Decide(p, e).Allow {
			n++
		}
	}
	return n
}

// Summary holds the numbers the evaluation compares (docs/evaluation.md §10.3).
type Summary struct {
	Errors   int `json:"errors"`
	Warnings int `json:"warnings"`
	Infos    int `json:"infos"`
	// Rules counts every list entry and variable of the merged policy.
	Rules               int `json:"rules"`
	RulesOutsidePresets int `json:"rules_outside_presets"`
}

func Summarize(doc *policy.Document, findings []Finding) Summary {
	var s Summary
	for _, f := range findings {
		switch f.Severity {
		case Error:
			s.Errors++
		case Warning:
			s.Warnings++
		case Info:
			s.Infos++
		}
	}
	count := func(o policy.Origin) {
		s.Rules++
		if !isPreset(o) {
			s.RulesOutsidePresets++
		}
	}
	for _, list := range [][]policy.Text{doc.Read, doc.Write, doc.Deny, doc.DenyWrite, doc.NetAllow, doc.NetDeny,
		doc.ExecAllow, doc.ExecDeny, doc.EnvPass, doc.CopyIn, doc.MachLookup, doc.RawSBPL} {
		for _, t := range list {
			count(t.Origin)
		}
	}
	for _, v := range doc.EnvSet {
		count(v.Name.Origin)
	}
	return s
}

func isPreset(o policy.Origin) bool { return strings.HasPrefix(o.File, "preset:") }

func finding(s Severity, check string, r policy.Rule, msg string) Finding {
	return Finding{s, check, r.String(), r.Origin, msg}
}

// linter holds a policy whose paths were expanded without looking at the disk.
type linter struct {
	p     *policy.Policy
	allow []policy.Rule
	homes []string // homes that hold the owner's files
}

func newLinter(p *policy.Policy) linter {
	doc := &policy.Document{
		ExecDefault: policy.Text{Value: "deny"}, HomeMode: policy.Text{Value: "real"}, RawSBPL: p.RawSBPL,
	}
	if p.ExecDefaultAllow {
		doc.ExecDefault.Value = "allow"
	}
	if p.ThrowawayHome {
		doc.HomeMode.Value = "throwaway"
	}
	for _, list := range [][]policy.Rule{p.Read, p.Write, p.Deny, p.DenyWrite, p.NetAllow, p.NetDeny, p.ExecAllow, p.ExecDeny, p.MachLookup} {
		for _, r := range list {
			add(doc, r)
		}
	}
	// Every text was resolved before, and only the treatment of symlinks
	// differs, so this fails only for a Policy that was not made by Resolve.
	q, err := (policy.Resolver{Dirs: systemDirs(p.Dirs), Canon: systemLinks}).Resolve(doc)
	if err != nil {
		q = p
	}
	l := linter{p: q, allow: q.AllowRules(), homes: []string{q.Dirs.RealHome}}
	if !q.ThrowawayHome && q.Dirs.Home != q.Dirs.RealHome {
		l.homes = append(l.homes, q.Dirs.Home)
	}
	return l
}

// lexical expands one rule the way newLinter does.
func lexical(d policy.Dirs, r policy.Rule) policy.Rule {
	doc := &policy.Document{ExecDefault: policy.Text{Value: "deny"}}
	add(doc, r)
	p, err := (policy.Resolver{Dirs: systemDirs(d), Canon: systemLinks}).Resolve(doc)
	if err != nil {
		return r
	}
	if rules := p.AllowRules(); len(rules) == 1 {
		return rules[0]
	}
	return r
}

func add(doc *policy.Document, r policy.Rule) {
	list := map[string]*[]policy.Text{
		"filesystem.read": &doc.Read, "filesystem.write": &doc.Write, "filesystem.deny": &doc.Deny, "filesystem.deny_write": &doc.DenyWrite,
		"network.allow": &doc.NetAllow, "network.deny": &doc.NetDeny,
		"exec.allow": &doc.ExecAllow, "exec.deny": &doc.ExecDeny,
		"platform.macos.mach_lookup": &doc.MachLookup,
	}[r.Section]
	if list != nil {
		*list = append(*list, policy.Text{Value: r.Text, Origin: r.Origin})
	}
}

// systemLinks undoes the aliases that every Mac has: three symlinks, and the
// second name of the data volume.
func systemLinks(p string) (string, []string) {
	const data = "/System/Volumes/Data"
	if within(p, data) && len(p) > len(data) {
		p = p[len(data):]
	}
	for _, dir := range []string{"/tmp", "/var", "/etc"} {
		if within(p, dir) {
			return "/private" + p, nil
		}
	}
	return p, nil
}

func systemDirs(d policy.Dirs) policy.Dirs {
	for _, dir := range []*string{&d.Home, &d.RealHome, &d.Workspace, &d.Tmp} {
		*dir, _ = systemLinks(*dir)
	}
	return d
}

// risks says what an allow rule reaches that deserves a look. A file rule gets
// one finding at most, the worst, so that counting findings counts rules.
func (l linter) risks(r policy.Rule) []Finding {
	var out []Finding
	switch r.Section {
	case "filesystem.read", "filesystem.write":
		if f, ok := l.fileRisk(r); ok {
			out = append(out, f)
		}
		if l.p.ThrowawayHome && strings.HasPrefix(r.Text, "${realhome}") {
			out = append(out, finding(Info, RealHome, r,
				"opens part of the real home to a run that has a throwaway one. If the files are needed as they are, list them under home.copy_in instead."))
		}
	case "network.allow":
		if f, ok := l.hostRisk(r); ok {
			out = append(out, f)
		}
	case "platform.macos.mach_lookup":
		out = append(out, machFinding(r))
	}
	return out
}

func (l linter) hostRisk(r policy.Rule) (Finding, bool) {
	if sock, ok := r.Host.Unix(); ok {
		return l.socketRisk(r, sock)
	}
	if r.Host.AnyHost() {
		return finding(Error, AnyHost, r,
			"lets the agent send data to any host. List the hosts the task needs; grant a one-off lookup with --overlay."), true
	}
	if suffix, ok := r.Host.Wildcard(); ok {
		if !strings.Contains(suffix, ".") {
			return finding(Error, AnyHost, r, fmt.Sprintf(
				"covers every site under .%s, and anybody can register one. List the hosts the task needs.", suffix)), true
		}
		return finding(Warning, WildcardHost, r, fmt.Sprintf(
			"covers every name under %s, also ones that other people may control. List the names the traces show.", suffix)), true
	}
	if host, _, ok := r.Host.Name(); ok {
		if a, err := netip.ParseAddr(host); err == nil {
			if isLocalNetwork(a) {
				return finding(Warning, Address, r,
					"reaches a machine on the local network, which the sandbox is meant to stop. Do this step outside the sandbox."), true
			}
			return finding(Warning, Address, r,
				"names an address, which does not say who answers there. Use the host name."), true
		}
	}
	return Finding{}, false
}

func isLocalNetwork(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsMulticast()
}

// keychainServices hand out keychain items, some of them without a prompt.
var keychainServices = []string{"com.apple.SecurityServer", "com.apple.securityd.xpc"}

func machFinding(r policy.Rule) Finding {
	if slices.Contains(keychainServices, r.Text) {
		return finding(Warning, Platform, r,
			"opens the login keychain, where other programs keep their tokens. Pass the one token the task needs with env.pass, or do this step outside the sandbox.")
	}
	if r.Text == "com.apple.trustd.agent" || r.Text == "com.apple.trustd" {
		return finding(Warning, Platform, r,
			"checks certificates outside the sandbox, and can be made to fetch any address on the way. For Go 1.27 or later, put SSL_CERT_FILE: /etc/ssl/cert.pem under env.set instead.")
	}
	return finding(Info, Platform, r,
		"uses the macOS-only section. Say what it is for in a comment; it is counted as something the policy language lacks.")
}

// launchOps ask the system to start or steer a program outside the sandbox.
var launchOps = regexp.MustCompile(`\b(lsopen|appleevent-send|job-creation)\b`)

func rawFinding(raw policy.Text) Finding {
	first, _, _ := strings.Cut(strings.TrimSpace(raw.Value), "\n")
	f := Finding{Warning, Platform, "platform.macos.raw_sbpl " + first, raw.Origin,
		"adds Seatbelt rules that policy check, explain, and the invariants cannot see. Use mach_lookup if that is all it needs."}
	if op := launchOps.FindString(raw.Value); op != "" {
		f.Severity = Error
		f.Message = "allows " + op + ", which starts or steers programs outside the sandbox. Do this step outside the sandbox."
	}
	return f
}

var secretName = regexp.MustCompile(`(?i)(^|_)([A-Z]*TOKEN|SECRETS?|PASSWORD|PASSWD|CREDENTIALS?|PAT|[A-Z]*KEY)(_|$)`)

// secretVariables stand for what a wildcard would let through.
var secretVariables = []string{
	"ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "AZURE_CLIENT_SECRET", "CARGO_REGISTRY_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN",
	"DOCKER_AUTH_CONFIG", "GEMINI_API_KEY", "GH_TOKEN", "GITHUB_TOKEN", "GITLAB_TOKEN", "GOOGLE_API_KEY",
	"HOMEBREW_GITHUB_API_TOKEN", "NODE_AUTH_TOKEN", "NPM_TOKEN", "OPENAI_API_KEY", "OPENROUTER_API_KEY", "SSH_PRIVATE_KEY",
}

func secretVariable(name string) string {
	prefix, wild := strings.CutSuffix(name, "*")
	if secretName.MatchString(prefix) {
		return "looks like a secret"
	}
	if wild {
		for _, v := range secretVariables {
			if strings.HasPrefix(v, prefix) {
				return "passes " + v + " too, if it is set"
			}
		}
	}
	return ""
}

// neverApplies explains why an allow rule has no effect at all.
func (l linter) neverApplies(r policy.Rule) string {
	switch r.Section {
	case "filesystem.read", "filesystem.write":
		denies := l.p.Deny
		if r.Section == "filesystem.write" {
			denies = slices.Concat(denies, l.p.DenyWrite)
		}
		for _, d := range denies {
			if d.Path.Covers(r.Path) {
				return fmt.Sprintf("is denied entirely by %s at %s. Remove one of the two.", d, d.Origin)
			}
		}
		for _, f := range l.p.Floor {
			if !f.WriteOnly && f.Path.Covers(r.Path) {
				return "is on the built-in sensitive list (" + f.Text + "), which no policy can open. Remove it."
			}
		}
		if h := l.p.HiddenHome; h != nil && h.Path.Covers(r.Path) && !r.ReachesHiddenHome() {
			return "lies in the real home, which a run with a throwaway home cannot see. Write it with ~ for the throwaway home, or with ${realhome}."
		}
	case "network.allow":
		for _, d := range l.p.NetDeny {
			if hostCovers(d, r) {
				return fmt.Sprintf("is denied entirely by %s at %s. Remove one of the two.", d, d.Origin)
			}
		}
	case "exec.allow":
		for _, d := range l.p.ExecDeny {
			if d.Path.Covers(r.Path) {
				return fmt.Sprintf("is denied entirely by %s at %s. Remove one of the two.", d, d.Origin)
			}
		}
	}
	return ""
}

// partlyBlocked says what the floor takes out of an allow rule.
func (l linter) partlyBlocked(r policy.Rule) string {
	write := r.Section == "filesystem.write"
	if !write && r.Section != "filesystem.read" {
		return ""
	}
	var cut []string
	for _, f := range l.p.Floor {
		if f.WriteOnly && !write {
			continue
		}
		if f.Path.Covers(r.Path) {
			return "can be read but never written: it is on the built-in sensitive list (" + f.Text + "). Move it to filesystem.read."
		}
		if floorCuts(f.Path, r.Path) && !slices.Contains(cut, f.Text) {
			cut = append(cut, f.Text)
		}
	}
	if len(cut) == 0 {
		return ""
	}
	list := strings.Join(cut[:min(3, len(cut))], ", ")
	if more := len(cut) - 3; more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return "does not open what the built-in sensitive list holds inside it: " + list + ". A task that needs those will still fail."
}

// redundant explains which other rule makes the i-th allow rule unnecessary.
func (l linter) redundant(i int) string {
	r := l.allow[i]
	if r.Section == "exec.allow" && l.p.ExecDefaultAllow {
		return "does nothing, because exec.default is allow. Remove it, or set exec.default to deny."
	}
	for j, o := range l.allow {
		// Of two rules that cover each other, the later one is redundant.
		if j == i || !l.allowCovers(o, r) || j > i && l.allowCovers(r, o) {
			continue
		}
		// If the wider rule is itself a problem, it is the one to remove.
		if worst(l.risks(o)) >= Warning {
			continue
		}
		return fmt.Sprintf("is covered by %s at %s. Remove it.", o, o.Origin)
	}
	return ""
}

func (l linter) allowCovers(a, b policy.Rule) bool {
	switch {
	case a.Section == "filesystem.write" && b.Section == "filesystem.read":
	case a.Section != b.Section:
		return false
	}
	switch a.Section {
	case "network.allow":
		return hostCovers(a, b)
	case "platform.macos.mach_lookup":
		return a.Text == b.Text
	}
	if l.p.HiddenHome != nil && b.ReachesHiddenHome() && !a.ReachesHiddenHome() {
		return false
	}
	return a.Path.Covers(b.Path)
}

// hostCovers reports whether network rule a matches everything b matches.
func hostCovers(a, b policy.Rule) bool {
	if sock, ok := b.Host.Unix(); ok {
		other, ok := a.Host.Unix()
		return ok && other.Covers(sock)
	}
	if port, ok := b.Host.Loopback(); ok {
		if port == 0 {
			other, ok := a.Host.Loopback()
			return ok && other == 0
		}
		return a.Host.Match(fmt.Sprintf("localhost:%d", port), true)
	}
	if host, port, ok := b.Host.Name(); ok {
		return a.Host.Match(fmt.Sprintf("%s:%d", host, port), false)
	}
	port := portOf(b)
	if b.Host.AnyHost() {
		return a.Host.AnyHost() && portOf(a) == port
	}
	suffix, _ := b.Host.Wildcard()
	return a.Host.Match(canary+"."+suffix+":"+port, false)
}

// portOf reads the port of a network rule that has no IPv6 literal.
func portOf(r policy.Rule) string {
	if _, port, ok := strings.Cut(r.Text, ":"); ok {
		return port
	}
	return "443"
}

// movable finds a way to read or write a denied path by first renaming a
// directory that a wildcard of the deny stands for. The backend holds only
// directories in place that the deny spells out.
func (l linter) movable(d policy.Rule) string {
	dir, rest := split(d.Path)
	for i := range len(rest) - 1 {
		if !strings.Contains(rest[i], "*") {
			continue
		}
		parent, err := glob.Under(dir, "/"+strings.Join(rest[:i+1], "/"))
		if err != nil {
			continue
		}
		tail := "/" + strings.Join(fill(rest[i+1:]), "/")
		for _, w := range l.p.Write {
			for _, from := range overlap(parent, w.Path) {
				if !d.Path.Match(from+tail) || !l.allowed(event.FSWrite, event.OpUnlink, from) {
					continue
				}
				if to := l.wayOut(d, from, tail); to != "" {
					name := strings.Join(rest[i+1:], "/")
					return fmt.Sprintf("does not hold: the agent may rename %s to %s and reach %s there. Name the directory instead of using a wildcard, or deny the name everywhere with /**/%s.",
						l.short(from), l.short(to), name, name)
				}
			}
		}
	}
	return ""
}

// wayOut finds where a directory can be moved so that the deny no longer
// covers the file in it.
func (l linter) wayOut(d policy.Rule, from, tail string) string {
	for _, w := range l.p.Write {
		full := filled(w.Path)
		for _, to := range []string{full, full + "-2/" + canary} {
			if within(to, from) || !w.Path.Match(to+"/"+canary) || d.Path.Match(to+tail) {
				continue
			}
			if l.allowed(event.FSWrite, "", to) && l.allowed(event.FSRead, "", to+tail) {
				return to
			}
		}
	}
	return ""
}

func (l linter) allowed(k event.Kind, op, path string) bool {
	return policy.Decide(l.p, event.Event{Kind: k, RawOp: op, Target: path}).Allow
}
