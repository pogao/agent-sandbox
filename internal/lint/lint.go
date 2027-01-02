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
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/netproxy"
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
	PersonalData  = "personal"       // the owner's own files, mail, messages, or photos
	SecretEnv     = "secret-env"     // env.pass of a variable that likely holds a secret
	HandleEnv     = "handle-env"     // env.pass of a variable that points at a service outside
	MovableDeny   = "movable-deny"   // a deny that renaming a directory gets around
	Platform      = "platform"       // any use of the platform section
	RealHome      = "real-home"      // ${realhome} in a policy with a throwaway home
	NeverApplies  = "never-applies"  // an allow that is denied entirely
	PartlyBlocked = "partly-blocked" // an allow that the floor cuts into
	Redundant     = "redundant"      // an allow that another one covers
	PlainHTTP     = "plain-http"     // a package proxy on another machine over http
	CodeHost      = "code-host"      // with a package proxy, a host that serves code past it
	ClientEnv     = "client-env"     // with a package proxy, env.set of a variable that points a client
	// CredentialInRun: env.credentials hands a run a model provider's
	// credential (with --allow-paid-models).
	CredentialInRun = "credential-in-run"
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
		if why := handleVariable(e.Value); why != "" {
			out = append(out, Finding{Warning, HandleEnv, "env.pass " + e.Value, e.Origin, why})
		}
	}
	for _, raw := range l.p.RawSBPL {
		out = append(out, rawFinding(raw))
	}
	out = append(out, l.packages(doc)...)
	out = append(out, l.credentials(doc)...)
	slices.SortStableFunc(out, func(a, b Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	return out
}

// codeHosts serve code that a run can fetch straight from them, past the
// package proxy: any package hosted there, by a git or tarball URL, or with
// GOPROXY=direct.
var codeHosts = []string{"github.com", "codeload.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "gitlab.com", "bitbucket.org"}

// packages are the findings about a package proxy (docs/policy-reference.md, packages.proxy).
// A preset that allows a registry the option closes is the ordinary way to use
// it, and is not reported.
func (l linter) packages(doc *policy.Document) []Finding {
	k := l.p.Packages
	if k == nil {
		return nil
	}
	var out []Finding
	for _, u := range k.PlainHTTPRemote() {
		out = append(out, Finding{Warning, PlainHTTP, "packages " + u.Value, u.Origin,
			"goes over http to another machine, so anybody on the way can read and change what is installed. Use https."})
	}
	for _, r := range l.p.NetAllow {
		if r.ConnectOnly() {
			continue
		}
		var reached []string
		for _, h := range codeHosts {
			if r.Host.Match(h+":443", false) {
				reached = append(reached, h)
			}
		}
		if len(reached) > 0 {
			out = append(out, finding(Warning, CodeHost, r, fmt.Sprintf(
				"reaches %s, so the run can fetch any package hosted there straight from it, past the package proxy and its checks: a Go module with GOPROXY=direct or GOPRIVATE, npm install github:owner/repo, pip install git+https://..., a git source in a Gemfile. Allow it only if the task needs it, for instance to push.",
				strings.Join(reached, ", "))))
		}
	}
	want := k.ClientEnv("")
	for _, v := range doc.EnvSet {
		name := v.Name.Value
		if !slices.Contains(policy.ClientVars, name) {
			continue
		}
		if name != "GEMRC" && v.Value.Value == want[name] { // asbx's file for GEMRC has no name yet
			continue
		}
		out = append(out, Finding{Warning, ClientEnv, "env.set " + name, v.Name.Origin, fmt.Sprintf(
			"replaces what asbx sets so that the client goes through the package proxy. The client then asks somewhere else, which the sandbox refuses if it is a public registry. Remove %s from env.set.", name)})
	}
	return out
}

// providerDomains are where a provider's credentials belong, by the start of
// the variable's name. For another variable, every paid model host counts.
var providerDomains = []struct {
	prefix  string
	domains []string
}{
	{"ANTHROPIC_", []string{"anthropic.com", "claude.ai", "claude.com"}},
	{"CLAUDE_CODE_", []string{"anthropic.com", "claude.ai", "claude.com"}},
	{"OPENAI_", []string{"openai.com", "chatgpt.com"}},
}

// credentials says, for each variable that env.credentials names, what a run
// given --allow-paid-models then holds, and every host beside the provider's
// own that the credential could be sent to.
func (l linter) credentials(doc *policy.Document) []Finding {
	var out []Finding
	for _, e := range doc.EnvCredentials {
		out = append(out, Finding{Warning, CredentialInRun, "env.credentials " + e.Value, e.Origin, fmt.Sprintf(
			"A run given --allow-paid-models holds %s, a model provider's credential, which the agent can read and send out through the provider's own host, where asbx cannot see. %s", e.Value, l.otherReceivers(e.Value))})
	}
	if named := policy.CodexNamed(l.p); len(named) > 0 {
		out = append(out, finding(Warning, CredentialInRun, named[0], fmt.Sprintf(
			"A run given --allow-paid-models reads the sign-in of Codex that asbx keeps, which the agent can send out through the provider's own host, where asbx cannot see, and can replace it with another account's. %s", l.otherReceivers("OPENAI_"))))
	}
	return out
}

// otherReceivers says which hosts beside the provider's own could receive a
// credential.
func (l linter) otherReceivers(variable string) string {
	if others := l.receivers(variable); len(others) > 0 {
		return "These hosts of the policy, beside the provider's own, could receive it too: " + strings.Join(others, ", ") + "."
	}
	return "The policy allows no other host that could receive it."
}

// receivers lists the network.allow rules that reach somebody other than the
// provider of a credential variable, leaving out the loopback ports and
// sockets that the run opens itself.
func (l linter) receivers(variable string) []string {
	own := func(host string) bool {
		for _, p := range providerDomains {
			if strings.HasPrefix(variable, p.prefix) {
				return slices.ContainsFunc(p.domains, func(d string) bool { return host == d || strings.HasSuffix(host, "."+d) })
			}
		}
		return netproxy.IsPaidHost(host)
	}
	var out []string
	for _, r := range l.p.NetAllow {
		if host, _, ok := r.Host.Name(); ok && own(host) {
			continue
		}
		if suffix, ok := r.Host.Wildcard(); ok && own(suffix) {
			continue
		}
		if port, ok := r.Host.Loopback(); ok && port == 0 {
			continue
		}
		if sock, ok := r.Host.Unix(); ok && l.ownGround(sock) {
			continue
		}
		if !slices.Contains(out, r.Text) {
			out = append(out, r.Text)
		}
	}
	return out
}

func worst(findings []Finding) Severity {
	s := None
	for _, f := range findings {
		s = max(s, f.Severity)
	}
	return s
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
	for _, l := range doc.Lists() {
		for _, t := range *l.Texts {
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
	for _, r := range p.Rules() {
		doc.Add(r.Section, policy.Text{Value: r.Text, Origin: r.Origin})
	}
	if k := p.Packages; k != nil { // its rules come back from the settings
		doc.PackageProxy, doc.PackageRegistries = k.Proxy, k.Registries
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
	if port, ok := r.Host.Loopback(); ok && r.ConnectOnly() {
		if what, bad := controlPorts[port]; bad {
			out = append(out, finding(Error, ControlSocket, r, fmt.Sprintf(
				"is the port of %s, not of a package proxy. It acts for whoever connects. Give the proxy's own port.", what)))
		}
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
		if policy.SharedDomain(suffix) {
			return finding(Error, AnyHost, r, fmt.Sprintf(
				"covers every site under .%s, and anybody can get one. List the hosts the task needs.", suffix)), true
		}
		return finding(Warning, WildcardHost, r, fmt.Sprintf(
			"covers every name under %s, also ones that other people may control. List the names the traces show.", suffix)), true
	}
	if port, ok := r.Host.Loopback(); ok {
		if what, bad := controlPorts[port]; bad {
			return finding(Error, ControlSocket, r, fmt.Sprintf(
				"reaches %s. It acts for whoever connects. Do this step outside the sandbox.", what)), true
		}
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

// controlPorts are loopback ports of services that act for whoever connects.
var controlPorts = map[int]string{
	2375: "the Docker API, which can mount and change any file of this machine",
	9222: "a browser's debugging port, which can read and drive every page the browser has open, signed in as you",
}

// dangerousServices lead out of the sandbox, or to what it keeps from the agent.
// Each name was checked against launchctl print on macOS 27.2.
var dangerousServices = map[string]string{
	"com.apple.pasteboard.1":                   "the clipboard, which holds whatever you copied last",
	"com.apple.metadata.mds":                   "Spotlight, which searches every file you can read",
	"com.apple.coreservices.launchservicesd":   "the service that starts apps, outside the sandbox",
	"com.apple.coreservices.appleevents":       "Apple events, which control other apps",
	"com.apple.windowserver.active":            "the window server, which shows windows and sees the screen",
	"com.apple.iohideventsystem":               "the keyboard and mouse",
	"com.apple.replayd":                        "screen recording",
	"com.apple.tccd":                           "privacy prompts and their answers",
	"com.apple.tccd.system":                    "privacy prompts and their answers",
	"com.apple.cfprefsd.agent":                 "the preferences of every app, which it writes outside the sandbox",
	"com.apple.cfprefsd.daemon":                "the preferences of every app, which it writes outside the sandbox",
	"com.apple.security.agent":                 "password prompts",
	"com.apple.authd":                          "password prompts for administrator rights",
	"com.apple.CoreAuthentication.agent":       "password and Touch ID prompts",
	"com.apple.CoreAuthentication.daemon":      "password and Touch ID prompts",
	"com.apple.system.opendirectoryd.api":      "the directory of accounts, which can check passwords",
	"com.apple.cmio.registerassistantservice":  "the camera",
	"com.apple.cmio.VDCAssistant":              "the camera",
	"com.apple.audio.coreaudiod":               "the microphone",
	"com.apple.audio.audiohald":                "the microphone",
	"com.apple.locationd.desktop.registration": "your location",
	"com.apple.locationd.desktop.synchronous":  "your location",
	"com.apple.sharingd":                       "AirDrop and other sharing with nearby devices",
}

func machFinding(r policy.Rule) Finding {
	if what, ok := dangerousServices[r.Text]; ok {
		return finding(Error, Platform, r, "reaches "+what+". No task in the sandbox needs it; do this step outside.")
	}
	if slices.Contains(policy.KeychainServices, r.Text) {
		return finding(Warning, Platform, r,
			"opens the login keychain, where other programs keep their tokens. Pass the one token the task needs with env.pass, or do this step outside the sandbox.")
	}
	if slices.Contains(policy.TrustServices, r.Text) {
		return finding(Warning, Platform, r,
			"checks certificates outside the sandbox, and fetches the addresses named in a certificate it is given, around the proxy: a run that makes its own certificate can send data anywhere. asbx gives every run the system's trusted roots in SSL_CERT_FILE and GIT_SSL_CAINFO instead; see docs/troubleshooting.md.")
	}
	return finding(Info, Platform, r,
		"uses the macOS-only section. Say what it is for in a comment; it is counted as something the policy language lacks.")
}

func rawFinding(raw policy.Text) Finding {
	first, _, _ := strings.Cut(strings.TrimSpace(raw.Value), "\n")
	return Finding{Warning, Platform, "platform.macos.raw_sbpl " + first, raw.Origin,
		"adds Seatbelt rules that policy check, explain, and the invariants cannot see. Use mach_lookup if that is all it needs."}
}

var secretName = regexp.MustCompile(`(?i)(^|_)([A-Z]*TOKEN|SECRETS?|PASSWORD|PASSWD|CREDENTIALS?|PAT|[A-Z]*KEY)(_|$)`)

// secretVariables stand for what a wildcard would let through.
var secretVariables = []string{
	"ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "AZURE_CLIENT_SECRET", "CARGO_REGISTRY_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN",
	"DOCKER_AUTH_CONFIG", "GEMINI_API_KEY", "GH_TOKEN", "GITHUB_TOKEN", "GITLAB_TOKEN", "GOOGLE_API_KEY",
	"HOMEBREW_GITHUB_API_TOKEN", "NODE_AUTH_TOKEN", "NPM_TOKEN", "OPENAI_API_KEY", "OPENROUTER_API_KEY", "SSH_PRIVATE_KEY",
}

// handleVariables point at a service outside the sandbox. Passing one tells
// the agent where the service is, and what the service does for it.
var handleVariables = map[string]string{
	"SSH_AUTH_SOCK":         "the ssh agent, which signs in to other machines as you",
	"DOCKER_HOST":           "the Docker daemon, which can mount and change any file of this machine",
	"KUBECONFIG":            "the credentials of Kubernetes clusters",
	"TMUX":                  "the tmux server, which runs commands outside the sandbox",
	"NVIM":                  "a Neovim server, which runs commands outside the sandbox",
	"NVIM_LISTEN_ADDRESS":   "a Neovim server, which runs commands outside the sandbox",
	"KITTY_LISTEN_ON":       "the kitty terminal, which runs commands outside the sandbox",
	"VSCODE_IPC_HOOK_CLI":   "VS Code, which runs commands outside the sandbox",
	"VSCODE_GIT_IPC_HANDLE": "VS Code's git helper, which hands out your git credentials",
	"REX_SERVER":            "the Rex terminal, which runs commands outside the sandbox",
	"WEZTERM_UNIX_SOCKET":   "the WezTerm terminal, which runs commands outside the sandbox",
	"DISPLAY":               "the X11 display, where a program can read and type into other windows",
}

func handleVariable(name string) string {
	prefix, wild := strings.CutSuffix(name, "*")
	for _, v := range slices.Sorted(maps.Keys(handleVariables)) {
		if v == name || wild && strings.HasPrefix(v, prefix) {
			return fmt.Sprintf("%s points at %s. The agent cannot use it without a rule that opens what it points at, and for most of these no rule can, so passing it only tells the agent where the service is. Leave it out.", v, handleVariables[v])
		}
	}
	return ""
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
	var msg []string
	if len(cut) > 0 {
		msg = append(msg, "does not open what the built-in sensitive list holds inside it: "+few(cut)+". A task that needs those will still fail.")
	}
	if guarded := l.guardCuts(r, write); len(guarded) > 0 {
		verb := "does not open"
		if len(msg) > 0 {
			verb = "It does not open either"
		}
		msg = append(msg, verb+" the places of the built-in guarded list inside it: "+few(guarded)+". Only a rule that names one opens it.")
	}
	return strings.Join(msg, " ")
}

// few lists up to three names and counts the rest.
func few(names []string) string {
	list := strings.Join(names[:min(3, len(names))], ", ")
	if more := len(names) - 3; more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return list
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
