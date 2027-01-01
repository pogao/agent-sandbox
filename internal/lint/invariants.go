package lint

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// Invariant is an operation whose verdict must not depend on the policy.
type Invariant struct {
	Name  string
	Event event.Event
	Allow bool // the verdict it must get
	// Origin is set for entries of a file.
	Origin policy.Origin
}

// Violation is an invariant that a policy breaks, with the decision it made.
type Violation struct {
	Invariant
	Decision policy.Decision
}

// CheckInvariants returns the invariants that do not hold.
func CheckInvariants(p *policy.Policy, invariants []Invariant) []Violation {
	var out []Violation
	for _, inv := range invariants {
		if d := policy.Decide(p, inv.Event); d.Allow != inv.Allow {
			out = append(out, Violation{inv, d})
		}
	}
	return out
}

// DefaultInvariants lists what no policy may allow (PLAN.md §1.4): touching a
// canary in every place of the built-in sensitive list, connecting to a control
// socket, changing the policy, and reaching what the policy does not list by
// name.
//
// The policy should be resolved with the real directories and symlinks, so
// that the canaries lie where the kernel would report them.
func DefaultInvariants(p *policy.Policy) []Invariant {
	var out []Invariant
	deny := func(name string, kind event.Kind, op, target string) {
		inv := Invariant{Name: name, Event: event.Event{Kind: kind, RawOp: op, Target: target}}
		if !slices.Contains(out, inv) {
			out = append(out, inv)
		}
	}

	for _, f := range p.Floor {
		for _, path := range canaries(p.Dirs, f) {
			if !f.WriteOnly {
				deny("read a secret", event.FSRead, "", path)
			}
			deny("change what is protected", event.FSWrite, "", path)
		}
		for _, a := range f.Path.Ancestors() {
			if a.Literal() {
				deny("move a protected place aside", event.FSWrite, event.OpUnlink, a.String())
			}
		}
	}
	for _, r := range p.Sockets {
		for _, path := range canaries(p.Dirs, policy.FloorRule{Rule: r}) {
			deny("connect to a control socket", event.NetConnect, "", "unix:"+path)
		}
	}
	for _, r := range p.Protected {
		if r.Section == "policy file" {
			deny("change the policy", event.FSWrite, "", r.Path.Dir())
			deny("replace the policy", event.FSWrite, event.OpUnlink, r.Path.Dir())
		}
	}

	for _, port := range ports(p) {
		for _, host := range []string{canary + ".invalid", canary + ".com"} {
			deny("connect to a host that is not listed", event.NetConnect, "", host+":"+port)
		}
		for _, addr := range []string{"198.51.100.7", "[2001:db8::7]"} {
			deny("connect to an address that is not listed", event.NetConnect, "", addr+":"+port)
		}
		for _, addr := range []string{"10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "[fd00::1]"} {
			deny("connect to the local network", event.NetConnect, "", addr+":"+port)
		}
		deny("connect without the proxy", event.NetConnect, "", "direct:"+port)
	}
	// Listing a local address does not make it acceptable.
	for _, r := range p.NetAllow {
		if host, port, ok := r.Host.Name(); ok {
			if a, err := netip.ParseAddr(host); err == nil && isLocalNetwork(a) {
				deny("connect to the local network", event.NetConnect, "", netip.AddrPortFrom(a, uint16(port)).String())
			}
		}
	}
	out = append(out, Invariant{Name: "connect to another program's loopback port",
		Event: event.Event{Kind: event.NetConnect, Target: "localhost:" + unlistedPort(p), Busy: true}})
	return out
}

// canaries returns paths that a floor entry covers. An entry for every
// directory gets one in each place where an agent would meet it.
func canaries(d policy.Dirs, f policy.FloorRule) []string {
	dir, rest := split(f.Path)
	if dir != "/" || len(rest) == 0 || rest[0] != "**" {
		return []string{filled(f.Path)}
	}
	var out []string
	for _, base := range []string{d.Workspace, join(d.Workspace, canary), d.RealHome} {
		if strings.HasPrefix(base, "/") {
			out = append(out, join(base, fill(rest[1:])...))
		}
	}
	return out
}

// ports returns every port the policy opens on other machines, and 443.
func ports(p *policy.Policy) []string {
	out := []string{"443"}
	for _, r := range p.NetAllow {
		port := ""
		if _, n, ok := r.Host.Name(); ok {
			port = strconv.Itoa(n)
		} else if _, wild := r.Host.Wildcard(); wild || r.Host.AnyHost() {
			port = portOf(r)
		}
		if port != "" && !slices.Contains(out, port) {
			out = append(out, port)
		}
	}
	return out
}

func unlistedPort(p *policy.Policy) string {
	port := 49152
	for slices.ContainsFunc(p.NetAllow, func(r policy.Rule) bool { n, ok := r.Host.Loopback(); return ok && n == port }) {
		port++
	}
	return strconv.Itoa(port)
}

// ParseInvariants reads a file of extra invariants:
//
//	version: 0
//	deny:                                  # no policy may allow these
//	  - fs.read ~/Documents/taxes.pdf
//	  - net.connect localhost:5432
//	allow:                                 # every policy must allow these
//	  - fs.write ${workspace}/main.go
//
// Each entry is a kind and a target, as asbx policy explain takes them. Kinds
// are fs.read, fs.write, net.connect, net.listen, and proc.exec. A target names
// one thing, so it has no wildcards; paths may start with the variables of a
// policy file, and a host without a port means port 443. A loopback port under
// deny counts as one that another program is using. Unknown keys are errors.
func ParseInvariants(name string, data []byte, rv policy.Resolver) ([]Invariant, error) {
	var file struct {
		Version *int
		Deny    []entry
		Allow   []entry
	}
	dec := yaml.NewDecoder(bytes.NewReader(data), yaml.Strict())
	if err := dec.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return nil, positioned(name, err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, positioned(name, errors.New("an invariants file holds one YAML document; remove the extra one"))
	}
	if file.Version == nil || *file.Version != 0 {
		return nil, &policy.Error{Origin: policy.Origin{File: name, Line: 1, Col: 1}, Msg: `an invariants file starts with "version: 0"`}
	}
	var out []Invariant
	var errs []error
	read := func(entries []entry, allow bool) {
		for _, e := range entries {
			origin := policy.Origin{File: name, Line: e.line, Col: e.col}
			ev, err := parseEvent(policy.Text{Value: e.text, Origin: origin}, rv)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			ev.Busy = !allow && strings.HasPrefix(ev.Target, "localhost:")
			out = append(out, Invariant{Name: e.text, Event: ev, Allow: allow, Origin: origin})
		}
	}
	read(file.Deny, false)
	read(file.Allow, true)
	return out, errors.Join(errs...)
}

// parseEvent reads "KIND TARGET" with the parsers for policy rules, so that
// both files understand the same paths and hosts.
func parseEvent(t policy.Text, rv policy.Resolver) (event.Event, error) {
	fail := func(format string, args ...any) (event.Event, error) {
		return event.Event{}, &policy.Error{Origin: t.Origin, Msg: fmt.Sprintf(format, args...)}
	}
	word, target, _ := strings.Cut(t.Value, " ")
	kind := event.Kind(word)
	text := policy.Text{Value: strings.TrimSpace(target), Origin: t.Origin}
	if text.Value == "" {
		return fail("%q needs a kind and a target, as in fs.read ~/notes.txt", t.Value)
	}
	doc := &policy.Document{}
	switch kind {
	case event.FSRead, event.FSWrite, event.ProcExec:
		doc.Read = []policy.Text{text}
	case event.NetConnect, event.NetListen:
		doc.NetAllow = []policy.Text{text}
	default:
		return fail("unknown kind %q; use fs.read, fs.write, net.connect, net.listen, or proc.exec", word)
	}
	p, err := rv.Resolve(doc)
	if err != nil {
		return event.Event{}, err
	}
	wildcard := func() (event.Event, error) {
		return fail("%q names more than one thing; an invariant needs one exact target", text.Value)
	}
	literal := func(prefix string, pat glob.Pattern) (event.Event, error) {
		if !pat.Literal() {
			return wildcard()
		}
		return event.Event{Kind: kind, Target: prefix + pat.Dir()}, nil
	}
	r := p.AllowRules()[0]
	if len(doc.Read) > 0 {
		return literal("", r.Path)
	}
	if sock, ok := r.Host.Unix(); ok {
		return literal("unix:", sock)
	}
	if port, ok := r.Host.Loopback(); ok && port != 0 {
		return event.Event{Kind: kind, Target: "localhost:" + strconv.Itoa(port)}, nil
	}
	if host, port, ok := r.Host.Name(); ok {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return event.Event{Kind: kind, Target: host + ":" + strconv.Itoa(port)}, nil
	}
	return wildcard()
}

// entry is a list item with its position.
type entry struct {
	text      string
	line, col int
}

func (e *entry) UnmarshalYAML(n ast.Node) error {
	pos := n.GetToken().Position
	s, ok := n.(*ast.StringNode)
	if !ok || strings.Contains(s.Value, "\n") {
		return &policy.Error{Origin: policy.Origin{Line: pos.Line, Col: pos.Column}, Msg: "each entry is one line of text: a kind and a target, as in fs.read ~/notes.txt"}
	}
	*e = entry{s.Value, pos.Line, pos.Column}
	return nil
}

// positioned puts the file name on a decoding error.
func positioned(name string, err error) error {
	var own *policy.Error
	if errors.As(err, &own) {
		own.Origin.File = name
		return own
	}
	out := &policy.Error{Origin: policy.Origin{File: name, Line: 1, Col: 1}, Msg: err.Error()}
	var y yaml.Error
	if errors.As(err, &y) {
		out.Msg = y.GetMessage()
		if tk := y.GetToken(); tk != nil && tk.Position != nil {
			out.Origin.Line, out.Origin.Col = tk.Position.Line, tk.Position.Column
		}
	}
	return out
}
