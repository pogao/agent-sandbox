package seatbelt

import (
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

var update = flag.Bool("update", false, "rewrite the golden files")

var dirs = policy.Dirs{Home: "/Users/dev", RealHome: "/Users/dev", Workspace: "/work/my \"app\"", Tmp: "/private/tmp/run"}

func compile(t *testing.T, text string, o Options) string {
	t.Helper()
	file := t.TempDir() + "/policy.yaml"
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Loader{Presets: presets.FS}.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	doc.Files = []string{"/work/policy.yaml"}
	p, err := policy.Resolver{Dirs: dirs}.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return Compile(p, o)
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	file := "testdata/" + name
	if *update {
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs; look at the change, then run go test -update. Got:\n%s", file, got)
	}
}

func TestCompileGolden(t *testing.T) {
	golden(t, "enforce.sb", compile(t, `version: 0
extends: [base]
filesystem:
  read: ["~/.gitconfig", "/opt/*/lib/**"]
  write: ["${workspace}/**"]
  deny: ["${workspace}/secret (1)/**"]
  deny_write: ["${workspace}/ci/**"]
exec: {default: deny, allow: ["/usr/bin/**"], deny: ["/usr/bin/id"]}
network:
  allow: ["example.com", "localhost:*", "localhost:8080", "unix:/private/tmp/s.sock"]
  deny: ["localhost:9000"]
platform:
  macos: {mach_lookup: [com.example.service]}
`, Options{Tag: "TAG", PlumbingPorts: []int{50000}, BusyPorts: []int{1234, 5000}}))

	p, err := policy.Resolver{Dirs: dirs}.Resolve(&policy.Document{})
	if err != nil {
		t.Fatal(err)
	}
	observe, err := CompileObserve(p, ObserveOptions{
		Options:    Options{Tag: "TAG", PlumbingPorts: []int{50000}, BusyPorts: []int{1234}},
		AllowWrite: []string{dirs.Workspace, dirs.Tmp}, DenyRead: []string{"/Users/real"},
	})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "observe.sb", observe)
}

// Whatever a path contains, it stays inside one string literal.
func FuzzQuote(f *testing.F) {
	for _, s := range []string{`x") (allow default) ("`, `\`, `\"`, `a\\"b`, "é", `#"`, ";"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		q := quote(s)
		if len(q) < 2 || q[0] != '"' || q[len(q)-1] != '"' {
			t.Fatalf("%q", q)
		}
		var back strings.Builder
		for i := 1; i < len(q)-1; i++ {
			if q[i] == '"' {
				t.Fatalf("%q ends the literal early", q)
			}
			if q[i] == '\\' {
				i++
				if i == len(q)-1 {
					t.Fatalf("%q escapes its closing quote", q)
				}
			}
			back.WriteByte(q[i])
		}
		if back.String() != s {
			t.Fatalf("%q reads back as %q", s, back.String())
		}
	})
}

func TestParseReport(t *testing.T) {
	for msg, want := range map[string]event.Record{
		"Sandbox: cat(64973) deny(1) file-read-data /private/etc/hosts\nTAG":                      {RawOp: "file-read-data", Arg: "/private/etc/hosts", Verdict: event.Deny, Proc: "cat", PID: 64973, Count: 1},
		"3 duplicate reports for Sandbox: my tool (x)(7) allow file-read-data /a b\nTAG":          {RawOp: "file-read-data", Arg: "/a b", Verdict: event.Allow, Proc: "my tool (x)", PID: 7, Count: 3},
		"Sandbox: node(9) deny(1) network-outbound remote:*:443\nTAG-rule":                        {RawOp: "network-outbound", Arg: "remote:*:443", Verdict: event.Deny, Proc: "node", PID: 9, Count: 1},
		"Sandbox: sh(9) allow process-fork\nTAG":                                                  {RawOp: "process-fork", Verdict: event.Allow, Proc: "sh", PID: 9, Count: 1},
		"Sandbox: ln(9) deny(1) forbidden-link-priv<file-read-data> /a/k /b/hl\nTAG":              {RawOp: "forbidden-link-priv<file-read-data>", Arg: "/a/k /b/hl", Verdict: event.Deny, Proc: "ln", PID: 9, Count: 1},
		"Sandbox: xattr(9) allow file-write-xattr path:/a/f xattr:com.apple.provenance\nTAG-rule": {RawOp: "file-write-xattr", Arg: "path:/a/f xattr:com.apple.provenance", Verdict: event.Allow, Proc: "xattr", PID: 9, Count: 1},
	} {
		body, tagged := stripTag(msg, "TAG")
		got, ok := parseReport(body)
		if !tagged || !ok || got != want {
			t.Errorf("%q\n got %+v (tagged %v, parsed %v)\nwant %+v", msg, got, tagged, ok, want)
		}
	}
	if _, ok := parseReport("something else"); ok {
		t.Error("parsed a line that is not a report")
	}
}

// A package proxy on loopback may be connected to, not listened on, whatever
// else opens its port (docs/policy-reference.md, packages.proxy).
func TestCompilePackageProxy(t *testing.T) {
	got := compile(t, "version: 0\nextends: [base, toolchain/node]\nnetwork: {allow: ['localhost:4873']}\npackages:\n  proxy: http://127.0.0.1:8080\n  registries: {npm: 'http://localhost:4873/', go: 'https://pkgs.example.com/go'}\n", Options{})
	for _, want := range []string{
		"(allow network-outbound (remote tcp \"localhost:8080\"))\n(deny network-bind network-inbound (local tcp \"localhost:8080\") (with message \"-rule\"))\n",
		"(allow network-bind network-inbound (local tcp \"localhost:4873\"))\n",
		"(deny network-bind network-inbound (local tcp \"localhost:4873\") (with message \"-rule\"))\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the profile lacks\n%s\ngot\n%s", want, got)
		}
	}
	if strings.Index(got, `(allow network-bind network-inbound (local tcp "localhost:*"))`) > strings.Index(got, `(deny network-bind network-inbound (local tcp "localhost:8080")`) ||
		strings.Index(got, `(allow network-bind network-inbound (local tcp "localhost:4873"))`) > strings.Index(got, `(deny network-bind network-inbound (local tcp "localhost:4873")`) {
		t.Error("an allow comes after the deny of a proxy's port, so it wins")
	}
	if strings.Count(got, `"localhost:8080"`) != 2 || strings.Contains(got, "pkgs.example.com") {
		t.Errorf("a port twice, or a remote proxy in the profile:\n%s", got)
	}
}
