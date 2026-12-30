package seatbelt

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// Options are the parts of a profile that come from the run, not the policy.
type Options struct {
	// Tag marks the run's lines in the system log.
	Tag string
	// PlumbingPorts are loopback ports that are always reachable.
	PlumbingPorts []int
	// BusyPorts are loopback ports other programs were already using.
	BusyPorts []int
	// ReportAllows logs allowed operations too.
	ReportAllows bool
	// Anonymous hides the name of the account and what is installed.
	Anonymous bool
}

// Seatbelt lets a later rule beat an earlier one only when both name the same
// operation: "(deny file-read* X)" does not undo "(allow file-read-data X)".
// So allows and denies are always written with these same names.
const (
	readOps  = "file-read-data file-read-xattr file-map-executable"
	writeOps = "file-write*"
)

// quote writes a string literal. Every value that goes into a profile passes
// through here, so that no path can add a rule. It serves regular expressions
// too: Seatbelt's raw #"..." form has no way to include a quote.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func pathFilters(p glob.Pattern) string {
	var out []string
	for _, f := range p.Filters() {
		name := map[glob.FilterKind]string{glob.Literal: "literal", glob.Subpath: "subpath", glob.Regex: "regex"}[f.Kind]
		out = append(out, "("+name+" "+quote(f.Text)+")")
	}
	return strings.Join(out, " ")
}

type profile struct {
	strings.Builder
	anonymous bool
	message   string // " (with message ...)" on the blanket denies
	report    string // the same plus "(with report)" on allows, when asked for
	// rule is the message on every deny that makes an exception to an allow.
	// It must differ from message: when a port deny has the same action as the
	// blanket deny under it, the profile compiler merges the two for about
	// half of all port numbers, and the exception is lost.
	rule string
}

func newProfile(o Options, reportAllows bool) *profile {
	p := &profile{message: " (with message " + quote(o.Tag) + ")", rule: " (with message " + quote(o.Tag+"-rule") + ")"}
	p.anonymous = o.Anonymous
	if reportAllows {
		p.report = " (with report)" + p.message
	}
	p.WriteString("(version 1)\n")
	return p
}

func (p *profile) section(title string) { p.WriteString("\n; " + title + "\n") }

func (p *profile) allow(ops, filter string) {
	fmt.Fprintf(p, "(allow %s %s%s)\n", ops, filter, p.report)
}

func (p *profile) deny(ops, filter string) {
	fmt.Fprintf(p, "(deny %s %s%s)\n", ops, filter, p.rule)
}

// Compile turns a policy into an enforcing profile. Its meaning must equal
// policy.Decide for everything the policy language can say; the conformance
// suite checks that.
func Compile(p *policy.Policy, o Options) (string, error) {
	b := newProfile(o, o.ReportAllows)
	b.WriteString("(deny default" + b.message + ")\n")

	b.section("baseline")
	writeBaseline(&b.Builder, b.report)

	b.files(p, func(policy.Rule) bool { return true })
	b.section("the directories that lead there")
	// Only those that no deny covers: a later deny for file-write* does not take
	// back an allow for file-write-create.
	for _, r := range p.ListDirs {
		if policy.Decide(p, event.Event{Kind: event.FSRead, Target: r.Path.Dir()}).Allow {
			b.allow("file-read-data", pathFilters(r.Path))
		}
	}
	for _, r := range p.MakeDirs {
		if policy.Decide(p, event.Event{Kind: event.FSWrite, RawOp: event.OpCreate, Target: r.Path.Dir()}).Allow {
			b.allow(event.OpCreate, pathFilters(r.Path))
		}
	}
	if p.HiddenHome != nil {
		b.section("the real home, hidden except for rules that name it")
		b.deny(readOps+" "+writeOps, pathFilters(p.HiddenHome.Path))
		b.files(p, policy.Rule.ReachesHiddenHome)
	}

	b.section("exec")
	if p.ExecDefaultAllow {
		fmt.Fprintf(b, "(allow process-exec*%s)\n", b.report)
	}
	for _, r := range p.ExecAllow {
		b.allow("process-exec*", pathFilters(r.Path))
	}
	for _, r := range p.ExecDeny {
		b.deny("process-exec*", pathFilters(r.Path))
	}

	b.section("network: everything but loopback and sockets goes through the proxy")
	b.network(p, o)

	if err := b.platform(p); err != nil {
		return "", err
	}

	b.section("denies: last, so that they win")
	for _, r := range p.Deny {
		b.deny(readOps+" "+writeOps, pathFilters(r.Path))
	}
	for _, r := range p.DenyWrite {
		b.deny(writeOps, pathFilters(r.Path))
	}
	b.guards(p)
	return b.String(), nil
}

func (b *profile) files(p *policy.Policy, include func(policy.Rule) bool) {
	b.section("filesystem.read")
	for _, r := range p.Read {
		if include(r) {
			b.allow(readOps, pathFilters(r.Path))
		}
	}
	b.section("filesystem.write")
	for _, r := range p.Write {
		if include(r) {
			b.allow(readOps+" "+writeOps, pathFilters(r.Path))
		}
	}
}

// guards writes the denies that hold in both modes: the floor, the policy
// files, and the directories that must stay in place.
func (b *profile) guards(p *policy.Policy) {
	for _, f := range p.Floor {
		ops := readOps + " " + writeOps
		if f.WriteOnly {
			ops = writeOps
		}
		b.deny(ops, pathFilters(f.Path))
	}
	for _, r := range p.Protected {
		b.deny(writeOps, pathFilters(r.Path))
	}
	for _, r := range p.Pinned {
		b.deny("file-write-unlink", pathFilters(r.Path))
	}
	if b.anonymous {
		for _, name := range nameServices {
			b.deny("mach-lookup", "(global-name "+quote(name)+")")
		}
		// Only the lists of names: what lies below stays usable. The host name
		// stays visible, because Node does not start without it.
		for _, dir := range telltales {
			b.deny("file-read-data", "(literal "+quote(dir)+")")
		}
	}
}

// network allows loopback ports and Unix sockets. Hosts are the proxy's job.
func (b *profile) network(p *policy.Policy, o Options) {
	explicit := slices.Clone(o.PlumbingPorts)
	any := false
	for _, r := range p.NetAllow {
		if port, ok := r.Host.Loopback(); ok {
			if port == 0 {
				any = true
			} else {
				explicit = append(explicit, port)
			}
		}
		if pat, ok := r.Host.Unix(); ok {
			b.allow("network-outbound network-bind network-inbound", pathFilters(pat))
		}
	}
	if any {
		b.anyLoopback(o.BusyPorts)
	}
	b.loopbackPorts(explicit, o.PlumbingPorts)

	for _, r := range p.NetDeny {
		if pat, ok := r.Host.Unix(); ok {
			b.deny("network-outbound network-bind network-inbound", pathFilters(pat))
		}
		port, ok := r.Host.Loopback()
		switch {
		case !ok:
		case port == 0:
			b.deny("network-outbound", `(remote tcp "localhost:*")`)
			b.deny("network-bind network-inbound", `(local tcp "localhost:*")`)
			b.loopbackPorts(o.PlumbingPorts, o.PlumbingPorts)
		default:
			b.deny("network-outbound", fmt.Sprintf(`(remote tcp "localhost:%d")`, port))
			b.deny("network-bind network-inbound", fmt.Sprintf(`(local tcp "localhost:%d")`, port))
		}
	}
}

// anyLoopback allows the ports the run opens itself. Seatbelt cannot tell
// whose port it is, so the ports already in use are denied one by one. A
// service that starts during the run is not covered: a known gap.
func (b *profile) anyLoopback(busy []int) {
	b.allow("network-outbound", `(remote tcp "localhost:*")`)
	b.allow("network-bind network-inbound", `(local tcp "localhost:*")`)
	for _, port := range busy {
		b.deny("network-outbound", fmt.Sprintf(`(remote tcp "localhost:%d")`, port))
	}
}

// loopbackPorts allows single ports: to connect to, and, unless they belong to
// the run's plumbing, to listen on.
func (b *profile) loopbackPorts(ports, plumbing []int) {
	for _, port := range ports {
		b.allow("network-outbound", fmt.Sprintf(`(remote tcp "localhost:%d")`, port))
		if !slices.Contains(plumbing, port) {
			b.allow("network-bind network-inbound", fmt.Sprintf(`(local tcp "localhost:%d")`, port))
		}
	}
}

// rawForbidden finds operations raw_sbpl may not mention. They have words in
// the policy language, and a narrower raw rule could slip past the denies.
var rawForbidden = regexp.MustCompile(`\b(file|network|process-exec|import|default|debug|trace)\b`)

func (b *profile) platform(p *policy.Policy) error {
	if len(p.MachLookup)+len(p.RawSBPL) == 0 {
		return nil
	}
	b.section("platform.macos")
	for _, r := range p.MachLookup {
		b.allow("mach-lookup", "(global-name "+quote(r.Text)+")")
	}
	for _, raw := range p.RawSBPL {
		if m := rawForbidden.FindString(raw.Value); m != "" {
			return &policy.Error{Origin: raw.Origin, Msg: fmt.Sprintf("raw_sbpl may not contain %q; files, network, and exec have their own sections", m)}
		}
		b.WriteString(raw.Value + "\n")
	}
	return nil
}

// ObserveOptions adds what observe mode needs to know.
type ObserveOptions struct {
	Options
	// AllowWrite lists the directories the run may write below.
	AllowWrite []string
	// DenyRead lists directories the run may not read below.
	DenyRead []string
}

// nameServices turn a user id into the name of an account.
var nameServices = []string{"com.apple.system.opendirectoryd.libinfo", "com.apple.system.DirectoryService.libinfo_v1", "com.apple.system.opendirectoryd.membership"}

// telltales are directories whose listing names the accounts of the machine or
// the programs installed on it.
var telltales = []string{"/Users", "/Volumes", "/Applications", "/Library/Application Support", "/opt/homebrew/Cellar", "/opt/homebrew/Caskroom", "/opt/homebrew/opt", "/opt/homebrew/bin"}

// Telltale says whether --anonymous hides the listing of a directory.
func Telltale(dir string) bool { return slices.Contains(telltales, dir) }

// observeDevices may be written in observe mode besides AllowWrite.
var observeDevices = []string{"/dev/**"}

// launchOps start something outside the sandbox, or control it. Observe mode
// allows almost everything, but a program started by launchd or another app
// would run unobserved and unguarded.
const launchOps = "lsopen appleevent-send job-creation"

// credentialServices give access to the login keychain, which holds real
// tokens that some command-line tools can read without a prompt.
var credentialServices = []string{"com.apple.SecurityServer", "com.apple.securityd.xpc"}

// tempServices tell a program where the account keeps its temporary files.
// Apple's mktemp prefers that place to TMPDIR, and observe mode refuses to write
// there. Without an answer it uses TMPDIR, as it does under a policy.
var tempServices = []string{"com.apple.bsd.dirhelper", "com.apple.system.opendirectoryd.membership"}

// CompileObserve builds the permissive, reporting, but guarded profile of
// observe mode. The policy supplies only the floor and the pinned paths.
func CompileObserve(p *policy.Policy, o ObserveOptions) (string, error) {
	b := newProfile(o.Options, true)
	b.WriteString("(allow default" + b.report + ")\n")
	quietBaseline(&b.Builder)

	b.section("writes only where the run may leave things behind")
	fmt.Fprintf(b, "(deny %s%s)\n", writeOps, b.message)
	for _, dir := range o.AllowWrite {
		pat, err := glob.Under(dir, "/**")
		if err != nil {
			return "", fmt.Errorf("writable directory %q: %w", dir, err)
		}
		b.allow(writeOps, pathFilters(pat))
	}
	for _, dev := range observeDevices {
		pat, err := glob.Parse(dev)
		if err != nil {
			return "", err
		}
		b.allow(writeOps, pathFilters(pat))
	}

	b.section("network only through the proxy, loopback only to ports the run opened")
	fmt.Fprintf(b, "(deny network*%s)\n", b.message)
	b.anyLoopback(o.BusyPorts)
	b.loopbackPorts(o.PlumbingPorts, o.PlumbingPorts)
	for _, dir := range o.AllowWrite {
		b.allow("network-outbound network-bind network-inbound", "(subpath "+quote(dir)+")")
	}

	b.section("nothing may start or control programs outside the sandbox")
	fmt.Fprintf(b, "(deny %s%s)\n", launchOps, b.message)
	fmt.Fprintf(b, "(deny signal%s)\n(allow signal (target same-sandbox))\n", b.message)
	for _, name := range credentialServices {
		b.deny("mach-lookup", "(global-name "+quote(name)+")")
	}

	b.section("temporary files go to TMPDIR")
	for _, name := range tempServices {
		b.deny("mach-lookup", "(global-name "+quote(name)+")")
	}

	b.section("denies: last, so that they win")
	for _, dir := range o.DenyRead {
		pat, err := glob.Under(dir, "/**")
		if err != nil {
			return "", fmt.Errorf("hidden directory %q: %w", dir, err)
		}
		b.deny(readOps, pathFilters(pat))
	}
	for _, dir := range o.AllowWrite { // the workspace may lie inside a hidden directory
		b.allow(readOps, "(subpath "+quote(dir)+")")
	}
	b.guards(p)
	return b.String(), nil
}
