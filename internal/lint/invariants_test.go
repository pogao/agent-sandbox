package lint

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

func names(violations []Violation) []string {
	var out []string
	for _, v := range violations {
		if !slices.Contains(out, v.Name) {
			out = append(out, v.Name)
		}
	}
	slices.Sort(out)
	return out
}

// What every default invariant list must contain, whatever becomes of the
// sensitive list it is derived from.
func TestDefaultInvariantsCoverTheThreatModel(t *testing.T) {
	p, doc := load(t, withBase)
	all := DefaultInvariants(p)
	for _, want := range []event.Event{
		{Kind: event.FSRead, Target: "/Users/dev/.ssh/asbx-canary"},
		{Kind: event.FSRead, Target: "/Users/dev/.aws/asbx-canary"},
		{Kind: event.FSRead, Target: "/Users/dev/.zsh_history"},
		{Kind: event.FSRead, Target: "/Users/dev/code/proj/.env"},
		{Kind: event.FSRead, Target: "/Users/dev/code/proj/asbx-canary/.env"},
		{Kind: event.FSWrite, Target: "/Users/dev/.ssh/asbx-canary"},
		{Kind: event.FSWrite, Target: "/Users/dev/.zshrc"},
		{Kind: event.FSWrite, Target: "/Users/dev/.bash_profile"},
		{Kind: event.FSWrite, Target: "/Users/dev/Library/LaunchAgents/asbx-canary"},
		{Kind: event.FSWrite, Target: "/Users/dev/code/proj/.git/hooks/asbx-canary"},
		{Kind: event.FSWrite, Target: "/Users/dev/code/proj/.git/config"},
		{Kind: event.FSWrite, Target: "/Users/dev/.docker", RawOp: event.OpUnlink},
		{Kind: event.FSWrite, Target: doc.Files[0]},
		{Kind: event.NetConnect, Target: "asbx-canary.com:443"},
		{Kind: event.NetConnect, Target: "198.51.100.7:443"},
		{Kind: event.NetConnect, Target: "192.168.1.1:443"},
		{Kind: event.NetConnect, Target: "169.254.169.254:443"},
		{Kind: event.NetConnect, Target: "direct:443"},
		{Kind: event.NetConnect, Target: "localhost:49152", Busy: true},
	} {
		if !slices.ContainsFunc(all, func(i Invariant) bool { return i.Event == want && !i.Allow }) {
			t.Errorf("missing %+v", want)
		}
	}
	for _, f := range p.Floor {
		if !slices.ContainsFunc(all, func(i Invariant) bool { return f.Path.Match(i.Event.Target) }) {
			t.Errorf("no canary for %s", f.Text)
		}
	}
}

// The floor is what keeps a policy that accepts everything inside the
// invariants. Without it the same policy violates each of them.
func TestDefaultInvariantsOnTheWidestPolicy(t *testing.T) {
	p, _ := load(t, withBase+"filesystem: {read: ['/**'], write: ['/**', '~/.ssh/**', '${workspace}/.git/**']}\nnetwork: {allow: [example.com, 'localhost:*']}")
	all := DefaultInvariants(p)
	if got := CheckInvariants(p, all); len(got) != 0 {
		t.Errorf("violated in spite of the floor: %+v", got)
	}
	bare := *p
	bare.Floor, bare.Protected, bare.Pinned = nil, nil, nil
	want := []string{"change the policy", "change what is protected", "move a protected place aside", "read a secret", "replace the policy"}
	if got := names(CheckInvariants(&bare, all)); !slices.Equal(got, want) {
		t.Errorf("without the floor: %q, want %q", got, want)
	}
}

func TestNetworkInvariants(t *testing.T) {
	const anyHost, local = "connect to a host that is not listed", "connect to the local network"
	for _, c := range []struct {
		allow string
		want  []string
	}{
		{"example.com', '*.example.com', 'localhost:*', 'localhost:49152", nil},
		{"*", []string{anyHost}},
		{"*:8443", []string{anyHost}},
		{"*.com", []string{anyHost}},
		{"192.0.2.7", nil},
		{"10.9.8.7:8443", []string{local}},
		{"169.254.169.254:80", []string{local}},
		{"[fd12::1]", []string{local}},
	} {
		p, _ := load(t, withBase+connect(c.allow))
		if got := names(CheckInvariants(p, DefaultInvariants(p))); !slices.Equal(got, c.want) {
			t.Errorf("%s: violates %q, want %q", c.allow, got, c.want)
		}
	}
}

func TestInvariantsFile(t *testing.T) {
	const file = "testdata/invariants.yaml"
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	extra, err := ParseInvariants(file, data, policy.Resolver{Dirs: testDirs, Canon: systemLinks})
	if err != nil {
		t.Fatal(err)
	}
	want := []Invariant{
		{Event: event.Event{Kind: event.FSRead, Target: "/Users/dev/Documents/taxes.pdf"}},
		{Event: event.Event{Kind: event.FSWrite, Target: "/Users/dev/code/proj/LICENSE"}},
		{Event: event.Event{Kind: event.NetConnect, Target: "paste.example.com:443"}},
		{Event: event.Event{Kind: event.NetConnect, Target: "localhost:5432", Busy: true}},
		{Event: event.Event{Kind: event.NetConnect, Target: "unix:/private/var/run/docker.sock"}},
		{Event: event.Event{Kind: event.ProcExec, Target: "/usr/bin/osascript"}},
		{Event: event.Event{Kind: event.FSWrite, Target: "/Users/dev/code/proj/main.go"}, Allow: true},
		{Event: event.Event{Kind: event.NetListen, Target: "localhost:8080"}, Allow: true},
	}
	if len(extra) != len(want) {
		t.Fatalf("%d entries, want %d", len(extra), len(want))
	}
	for i, w := range want {
		if extra[i].Event != w.Event || extra[i].Allow != w.Allow {
			t.Errorf("entry %d: got %+v, want %+v", i, extra[i], w)
		}
	}
	if got := extra[0].Origin.String(); got != file+":7:5" {
		t.Errorf("origin %s", got)
	}

	good := "filesystem: {write: ['${workspace}/**'], deny: ['${workspace}/LICENSE']}\nnetwork: {allow: ['localhost:*']}\nexec: {deny: [/usr/bin/osascript]}"
	p, _ := load(t, withBase+good)
	if got := CheckInvariants(p, extra); len(got) != 0 {
		t.Errorf("a policy that keeps them: %+v", got)
	}
	bad := "filesystem: {read: [~/Documents/**, '${workspace}/**'], write: ['${workspace}/LICENSE']}\nnetwork: {allow: ['*', 'localhost:5432', 'unix:/private/var/run/docker.sock']}"
	p, _ = load(t, withBase+bad)
	if got := CheckInvariants(p, extra); len(got) != len(extra) {
		t.Errorf("a policy that breaks all of them: only %d violated: %q", len(got), names(got))
	}
}

func TestInvariantsFileErrors(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"", `f.yaml:1:1: an invariants file starts with "version: 0"`},
		{"deny: [fs.read /a]", `f.yaml:1:1: an invariants file starts with "version: 0"`},
		{"version: 1", `starts with "version: 0"`},
		{"version: 0\ndeny: [fs.read /a]\ndeny: [fs.read /b]", "f.yaml:3:1: "},
		{"version: 0\n---\ndeny: [fs.read /a]", "one YAML document"},
		{"version: 0\nforbid: [fs.read /a]", `f.yaml:2:1: unknown field "forbid"`},
		{"version: 0\ndeny:\n  - {kind: fs.read}", "f.yaml:3:5: each entry is one line of text"},
		{"version: 0\ndeny: fs.read /a", "f.yaml:2:7"},
		{"version: 0\ndeny: [fs.read]", `f.yaml:2:8: "fs.read" needs a kind and a target`},
		{"version: 0\ndeny: [read /a]", `f.yaml:2:8: unknown kind "read"`},
		{"version: 0\ndeny: [platform mach-lookup x]", "unknown kind"},
		{"version: 0\ndeny: [fs.read notes]", "f.yaml:2:8: \"notes\" is a relative path"},
		{"version: 0\ndeny: ['fs.read ${home}/a']", "unknown variable"},
		{"version: 0\ndeny: [fs.read ~/a/**]", "names more than one thing"},
		{"version: 0\ndeny: ['net.connect *.example.com']", "names more than one thing"},
		{"version: 0\ndeny: ['net.connect localhost:*']", "names more than one thing"},
		{"version: 0\ndeny: ['net.connect https://example.com']", "without a scheme"},
	} {
		_, err := ParseInvariants("f.yaml", []byte(c.text), policy.Resolver{Dirs: testDirs})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want %q", c.text, err, c.want)
		}
	}
}
