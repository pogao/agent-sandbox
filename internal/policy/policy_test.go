package policy

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
	"github.com/pogao/agent-sandbox/presets"
)

var testDirs = Dirs{Home: "/Users/dev", RealHome: "/Users/dev", Workspace: "/Users/dev/proj", Tmp: "/private/tmp/run"}

var testPresets = fstest.MapFS{
	"base.yaml":         {Data: []byte("version: 0\nexec: {default: allow}\nfilesystem:\n  read: [/usr/**]\n")},
	"toolchain/go.yaml": {Data: []byte("version: 0\nextends: [base]\nfilesystem:\n  read: [~/go/**]\n  deny: [~/go/secret/**]\n")},
}

func write(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func load(t *testing.T, text string, overlays ...string) *Policy {
	t.Helper()
	p, err := tryLoad(t, text, overlays...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func tryLoad(t *testing.T, text string, overlays ...string) (*Policy, error) {
	t.Helper()
	var files []string
	for _, o := range overlays {
		files = append(files, write(t, "overlay.yaml", o))
	}
	doc, err := Loader{Presets: testPresets}.Load(write(t, "policy.yaml", text), files...)
	if err != nil {
		return nil, err
	}
	return Resolver{Dirs: testDirs}.Resolve(doc)
}

type want struct {
	kind   event.Kind
	target string
	allow  bool
	reason Reason
}

func check(t *testing.T, p *Policy, wants []want) {
	t.Helper()
	for _, w := range wants {
		d := Decide(p, event.Event{Kind: w.kind, Target: w.target})
		if d.Allow != w.allow || d.Reason != w.reason {
			t.Errorf("%s %s: allow=%v by %q (%s), want allow=%v by %q", w.kind, w.target, d.Allow, d.Reason, d.Rule, w.allow, w.reason)
		}
	}
}

const sample = `version: 0
extends: [base]
filesystem:
  read:
    - ~/.gitconfig
    - ~/.ssh/**
  write:
    - ${workspace}/**
    - ${tmp}/**
  deny:
    - ${workspace}/secrets/**
network:
  allow:
    - api.example.com
    - "*.cdn.example.com"
    - plain.example.com:80
    - 192.0.2.7
    - localhost:8080
    - unix:/var/run/thing.sock
  deny:
    - bad.cdn.example.com
exec:
  deny: [/usr/bin/osascript]
`

func TestDecide(t *testing.T) {
	p := load(t, sample)
	check(t, p, []want{
		// Deny by default (rule 1), and write implies read (rule 3).
		{event.FSRead, "/Users/dev/other", false, ByDefault},
		{event.FSRead, "/Users/dev/.gitconfig", true, ByAllow},
		{event.FSWrite, "/Users/dev/.gitconfig", false, ByFloor},
		{event.FSWrite, "/Users/dev/proj/a.go", true, ByAllow},
		{event.FSRead, "/Users/dev/proj/a.go", true, ByAllow},
		{event.FSRead, "/Users/dev/proj", true, ByAllow},
		{event.FSRead, "/Users/dev/project2/a", false, ByDefault},
		// Deny beats allow (rule 2), in any letter case.
		{event.FSRead, "/Users/dev/proj/secrets/k", false, ByDeny},
		{event.FSRead, "/Users/dev/proj/SECRETS/k", false, ByDeny},
		{event.FSWrite, "/Users/dev/proj/secrets", false, ByDeny},
		// The floor beats an explicit allow (rule 11).
		{event.FSRead, "/Users/dev/.ssh/id_ed25519", false, ByFloor},
		{event.FSRead, "/Users/dev/proj/.env", false, ByFloor},
		{event.FSWrite, "/Users/dev/proj/.git/hooks/pre-commit", false, ByFloor},
		{event.FSRead, "/Users/dev/proj/.git/hooks/pre-commit", true, ByAllow},
		{event.FSWrite, "/Users/dev/proj/.git/config.lock", false, ByFloor},
		{event.FSWrite, "/Users/dev/proj/.git/index", true, ByAllow},
		// Metadata is not controlled (rule 6).
		{event.FSMeta, "/Users/dev/.ssh", true, Uncontrolled},
		// Network (rule 7).
		{event.NetConnect, "api.example.com:443", true, ByAllow},
		{event.NetConnect, "API.Example.com.:443", true, ByAllow},
		{event.NetConnect, "api.example.com:80", false, ByDefault},
		{event.NetConnect, "x.api.example.com:443", false, ByDefault},
		{event.NetConnect, "a.cdn.example.com:443", true, ByAllow},
		{event.NetConnect, "a.b.cdn.example.com:443", true, ByAllow},
		{event.NetConnect, "cdn.example.com:443", false, ByDefault},
		{event.NetConnect, "evilcdn.example.com:443", false, ByDefault},
		{event.NetConnect, "bad.cdn.example.com:443", false, ByDeny},
		{event.NetConnect, "plain.example.com:80", true, ByAllow},
		{event.NetConnect, "192.0.2.7:443", true, ByAllow},
		{event.NetConnect, "192.0.2.8:443", false, ByDefault},
		{event.NetConnect, "localhost:8080", true, ByAllow},
		{event.NetConnect, "127.0.0.1:8080", true, ByAllow},
		{event.NetListen, "localhost:8080", true, ByAllow},
		{event.NetConnect, "localhost:8081", false, ByDefault},
		{event.NetConnect, "direct:8080", false, ByDefault},
		{event.NetConnect, "unix:/var/run/thing.sock", true, ByAllow},
		{event.NetConnect, "unix:/var/run/docker.sock", false, ByFloor},
		{event.NetConnect, "unix:/var/run/mDNSResponder", false, ByDefault},
		// Exec.
		{event.ProcExec, "/bin/ls", true, ByAllow},
		{event.ProcExec, "/usr/bin/osascript", false, ByDeny},
		{event.Platform, "mach-lookup com.apple.logd", false, NoVocabulary},
	})
}

// Docker names its sockets docker*.sock, and Docker Desktop keeps dozens more
// in its container and in ~/.docker/run. No rule opens any of them.
func TestDockerSocketsAreOnTheFloor(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nnetwork: {allow: ['unix:~/**', 'unix:${workspace}/**']}\n")
	check(t, p, []want{
		{event.NetConnect, "unix:/Users/dev/Library/Containers/com.docker.docker/Data/docker.raw.sock", false, ByFloor},
		{event.NetConnect, "unix:/Users/dev/Library/Containers/com.docker.docker/Data/backend.sock", false, ByFloor},
		{event.NetConnect, "unix:/Users/dev/.docker/run/docker-proxy.sock", false, ByFloor},
		{event.NetConnect, "unix:/Users/dev/.docker/run/user-analytics.otlp.grpc.sock", false, ByFloor},
		{event.NetConnect, "unix:/Users/dev/proj/docker-cli.sock", false, ByFloor},
		{event.NetConnect, "unix:/Users/dev/proj/dev.sock", true, ByAllow},
	})
}

func TestStarNeverCoversLiteralsOrLoopback(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nnetwork: {allow: ['*']}\n")
	check(t, p, []want{
		{event.NetConnect, "anything.example.org:443", true, ByAllow},
		{event.NetConnect, "10.0.0.1:443", false, ByDefault},
		{event.NetConnect, "[2001:db8::1]:443", false, ByDefault},
		{event.NetConnect, "localhost:443", false, ByDefault},
	})
}

func TestLoopbackWildcardSkipsBusyPorts(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nnetwork: {allow: ['localhost:*']}\n")
	if !Decide(p, event.Event{Kind: event.NetConnect, Target: "localhost:51250"}).Allow {
		t.Error("a port this run opened should be allowed")
	}
	if d := Decide(p, event.Event{Kind: event.NetConnect, Target: "localhost:1234", Busy: true}); d.Allow || d.Note == "" {
		t.Errorf("a port in use before the run: %+v, want denied with a note", d)
	}
}

func TestDecisionNamesRuleAndOrigin(t *testing.T) {
	p := load(t, sample)
	d := Decide(p, event.Event{Kind: event.FSRead, Target: "/Users/dev/.gitconfig"})
	if d.Rule != "filesystem.read ~/.gitconfig" || d.Origin.Line != 5 || filepath.Base(d.Origin.File) != "policy.yaml" {
		t.Errorf("got rule %q at %s, want filesystem.read ~/.gitconfig at policy.yaml line 5", d.Rule, d.Origin)
	}
	d = Decide(p, event.Event{Kind: event.FSRead, Target: "/usr/lib/x"})
	if d.Origin.File != "preset:base" {
		t.Errorf("origin = %s, want preset:base", d.Origin)
	}
}

func TestPresetDenyCannotBeWeakened(t *testing.T) {
	p := load(t, "version: 0\nextends: [toolchain/go]\nfilesystem: {write: [~/go/**]}\n")
	check(t, p, []want{
		{event.FSWrite, "/Users/dev/go/src/x", true, ByAllow},
		{event.FSWrite, "/Users/dev/go/pkg/x", false, ByGuard}, // a package store: ~/go/** does not name it
		{event.FSRead, "/Users/dev/go/secret/x", false, ByDeny},
	})
}

func TestOverlayAddsButNeverWeakens(t *testing.T) {
	overlay := "version: 0\nfilesystem: {read: [/opt/tool/**, '~/.aws/**', '${workspace}/secrets/**']}\n"
	p := load(t, sample, overlay)
	check(t, p, []want{
		{event.FSRead, "/opt/tool/x", true, ByAllow},
		{event.FSRead, "/Users/dev/.aws/credentials", false, ByFloor},
		{event.FSRead, "/Users/dev/proj/secrets/k", false, ByDeny},
	})
}

func TestPolicyFilesProtectThemselves(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	common := filepath.Join(dir, "common.yaml")
	main := filepath.Join(dir, "main.yaml")
	os.WriteFile(common, []byte("version: 0\nextends: [base]\n"), 0o644)
	os.WriteFile(main, []byte("version: 0\nextends: [./common.yaml]\nfilesystem: {write: ['${workspace}/**']}\n"), 0o644)
	doc, err := Loader{Presets: testPresets}.Load(main)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Resolver{Dirs: Dirs{Home: "/Users/dev", RealHome: "/Users/dev", Workspace: dir, Tmp: "/tmp/x"}}.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{main, common} {
		if Decide(p, event.Event{Kind: event.FSWrite, Target: f}).Allow {
			t.Errorf("the agent may write the policy file %s", f)
		}
		if !Decide(p, event.Event{Kind: event.FSRead, Target: f}).Allow {
			t.Errorf("reading %s should still be allowed", f)
		}
	}
	if !Decide(p, event.Event{Kind: event.FSWrite, Target: filepath.Join(dir, "other")}).Allow {
		t.Error("other files in the workspace should be writable")
	}
}

func TestParentsOfDeniedPathsCannotBeMoved(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nfilesystem: {write: ['${workspace}/**'], deny: ['${workspace}/a/b/key']}\n")
	unlink := func(path string) bool {
		return Decide(p, event.Event{Kind: event.FSWrite, RawOp: "file-write-unlink", Target: path}).Allow
	}
	for path, want := range map[string]bool{
		"/Users/dev/proj/a": false, "/Users/dev/proj/a/b": false, "/Users/dev/proj/a/c": true,
		"/Users/dev/proj/.git": false,
	} {
		if unlink(path) != want {
			t.Errorf("unlink %s allowed = %v, want %v", path, !want, want)
		}
	}
	if !Decide(p, event.Event{Kind: event.FSWrite, RawOp: "file-write-mode", Target: "/Users/dev/proj/a"}).Allow {
		t.Error("changing the mode of a parent does not move the denied path and should be allowed")
	}
}

func TestDenySymlinkCoversLinkAndTarget(t *testing.T) {
	canon := func(p string) (string, []string) {
		if rest, ok := strings.CutPrefix(p, "/Users/dev/link"); ok {
			return "/Volumes/real" + rest, []string{"/Users/dev/link"}
		}
		return p, nil
	}
	doc := &Document{ExecDefault: Text{Value: "allow"}, Write: []Text{{Value: "/**"}}, Deny: []Text{{Value: "~/link/**"}}}
	p, err := Resolver{Dirs: testDirs, Canon: canon}.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	check(t, p, []want{
		{event.FSRead, "/Volumes/real/x", false, ByDeny},
		{event.FSWrite, "/Users/dev/link", false, ByDeny},
	})
}

// raw_sbpl is for what the language has no word for. It cannot say what the
// language can, nor lead out of the sandbox.
func TestRawSBPL(t *testing.T) {
	for raw, ok := range map[string]bool{
		`(allow ipc-posix-shm-read-data (ipc-posix-name "x"))`: true,
		`(allow file-read* (subpath "/"))`:                     false,
		`(allow network-outbound)`:                             false,
		`(allow default)`:                                      false,
		`(import "/tmp/x.sb")`:                                 false,
		`(allow signal)`:                                       false,
		`(allow lsopen)`:                                       false,
		`(allow appleevent-send)`:                              false,
		`(allow job-creation)`:                                 false,
	} {
		if _, err := tryLoad(t, "version: 0\nextends: [base]\nplatform:\n  macos:\n    raw_sbpl: |\n      "+raw+"\n"); (err == nil) != ok {
			t.Errorf("%s: err = %v, want accepted = %v", raw, err, ok)
		}
	}
}

// not_needed only gives a denial its reason. An allow rule, a deny rule, and
// the sensitive list all go before it.
func TestNotNeeded(t *testing.T) {
	p := load(t, `version: 0
exec: {default: allow}
filesystem:
  read: [~/cache/mine/**]
  deny: [~/cache/private/**]
  not_needed: [~/cache/**, ~/.ssh/**]
platform:
  macos:
    mach_lookup: [com.example.used]
    not_needed: [com.example.used, com.example.spare]
`)
	check(t, p, []want{
		{event.FSRead, "/Users/dev/cache/x", false, NotNeeded},
		{event.FSWrite, "/Users/dev/cache/mine/x", false, NotNeeded},
		{event.FSRead, "/Users/dev/cache/mine/x", true, ByAllow},
		{event.FSRead, "/Users/dev/cache/private/x", false, ByDeny},
		{event.FSRead, "/Users/dev/.ssh/id", false, ByFloor},
		{event.FSRead, "/Users/dev/other", false, ByDefault},
		{event.Platform, "mach-lookup com.example.used", true, ByAllow},
		{event.Platform, "mach-lookup com.example.spare", false, NotNeeded},
		{event.Platform, "mach-lookup com.example.other", false, NoVocabulary},
	})
}

func TestDirectoriesOnTheWayToWhatIsNotNeeded(t *testing.T) {
	p := load(t, "version: 0\nexec: {default: allow}\nfilesystem: {not_needed: [~/Library/tool/**]}\n")
	for _, tt := range []struct {
		op     string
		target string
		want   Reason
	}{
		{event.OpCreate, "/Users/dev/Library", NotNeeded},
		{event.OpUnlink, "/Users/dev/Library", ByDeny}, // it leads to the sensitive list
		{"file-write-data", "/Users/dev/Library", ByDefault},
		{event.OpCreate, "/Users/dev/Library/other", ByDefault},
	} {
		if d := Decide(p, event.Event{Kind: event.FSWrite, RawOp: tt.op, Target: tt.target}); d.Allow || d.Reason != tt.want {
			t.Errorf("%s %s: allow=%v by %q, want a denial by %q", tt.op, tt.target, d.Allow, d.Reason, tt.want)
		}
	}
}

func TestStateBelongsToOneWorkspace(t *testing.T) {
	p := load(t, "version: 0\nexec: {default: allow}\nfilesystem: {write: ['${state}/go/**']}\nenv: {set: {GOPATH: '${state}/go'}}\n")
	own := testDirs.State()
	if want := "/Users/dev/Library/Caches/asbx/proj-"; !strings.HasPrefix(own, want) || p.EnvSet[0].Value != own+"/go" {
		t.Errorf("${state} is %s, GOPATH is %s; want a directory below %s", own, p.EnvSet[0].Value, want)
	}
	d := testDirs
	d.Workspace = "/Users/dev/other/proj"
	check(t, p, []want{
		{event.FSWrite, own + "/go/pkg/x", true, ByAllow},
		{event.FSWrite, d.State() + "/go/pkg/x", false, ByDefault},
	})
	d.Home = "/private/tmp/throwaway"
	if s := d.State(); !strings.HasPrefix(s, d.Home+"/") {
		t.Errorf("the state of a run with a throwaway home outlives it: %s", s)
	}
}

func TestVariablesAreLiteral(t *testing.T) {
	doc := &Document{ExecDefault: Text{Value: "allow"}, Write: []Text{{Value: "${workspace}/**"}}}
	d := testDirs
	d.Workspace = "/Users/dev/a*b"
	p, err := Resolver{Dirs: d}.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	check(t, p, []want{
		{event.FSWrite, "/Users/dev/a*b/x", true, ByAllow},
		{event.FSWrite, "/Users/dev/aXb/x", false, ByDefault},
	})
}

func TestWorkspaceMustNotContainHome(t *testing.T) {
	for _, ws := range []string{"/", "/Users", "/Users/dev", "/users/DEV"} {
		d := testDirs
		d.Workspace = ws
		if _, err := (Resolver{Dirs: d}).Resolve(&Document{}); err == nil {
			t.Errorf("workspace %s was accepted", ws)
		}
	}
}

// A run may write everything in its workspace.
func TestWorkspaceMustNotHoldSensitiveOrSharedPlaces(t *testing.T) {
	for ws, ok := range map[string]bool{
		"/Users/dev/Library":                             false,
		"/Users/dev/Library/Application Support":         false,
		"/Users/dev/Library/Application Support/mytool":  true,
		"/Users/dev/Documents":                           false,
		"/Users/dev/Documents/project":                   true,
		"/Users/dev/.ssh/work":                           false,
		"/Users/dev/.config":                             false,
		"/Users/dev/.config/mytool":                      true,
		"/Users/dev/repos":                               true,
		"/private/tmp":                                   false,
		"/private/tmp/project":                           true,
		"/private/var":                                   false,
		"/private/var/folders/xy/abc/T":                  false,
		"/private/var/folders/xy/abc/T/project":          true,
		"/Volumes":                                       false,
		"/Volumes/Backup":                                false,
		"/Volumes/Backup/project":                        true,
		"/Library":                                       true, // holds nothing on the list
		"/Users/dev/Library/Application Support/Firefox": false,
		"/Users/dev/.config/gh":                          false, // guarded
		"/Users/dev/.vim":                                false, // guarded against writes
		"/Users/dev/.cargo":                              false, // holds credentials*
		"/Users/dev/Documents/project/sub":               true,  // inside a guarded place
		"/Users/Shared/project":                          true,
	} {
		d := testDirs
		d.Workspace = ws
		_, err := (Resolver{Dirs: d}).Resolve(&Document{})
		if (err == nil) != ok {
			t.Errorf("workspace %s: err = %v, want accepted = %v", ws, err, ok)
		}
	}
}

func TestErrorsPointAtTheProblem(t *testing.T) {
	tests := []struct {
		name, text string
		line       int
		msg        string
	}{
		{"unknown key", "version: 0\nfilesystem:\n  reed: [/a]\n", 3, `unknown key "reed" in filesystem; allowed keys are deny, deny_write, not_needed, read, write`},
		{"unknown top key", "version: 0\nfiles: {}\n", 2, "unknown key"},
		{"wrong type", "version: 0\nfilesystem:\n  read: /a\n", 3, "must be a list"},
		{"number in list", "version: 0\nnetwork:\n  allow:\n    - 443\n", 4, "must be a string"},
		{"bare tilde", "version: 0\nfilesystem:\n  read:\n    - ~\n", 4, "bare ~"},
		{"unquoted star", "version: 0\nnetwork:\n  allow:\n    - *.example.com\n", 4, "quotes"},
		{"no version", "filesystem: {}\n", 1, "version"},
		{"future version", "version: 1\n", 1, "must be 0"},
		{"bad choice", "version: 0\nexec: {default: maybe}\n", 2, "one of allow, deny"},
		{"duplicate key", "version: 0\nexec: {default: allow}\nexec: {default: deny}\n", 3, ""},
		{"no exec default", "version: 0\n", 0, "exec.default"},
		{"unknown preset", "version: 0\nextends: [nope]\n", 2, "the presets are base, toolchain/go"},
		{"relative path", "version: 0\nextends: [base]\nfilesystem: {read: [src]}\n", 3, "relative path"},
		{"unknown variable", "version: 0\nextends: [base]\nfilesystem:\n  read:\n    - ${wrkspace}/x\n", 5, "unknown variable"},
		{"variable in the middle", "version: 0\nextends: [base]\nfilesystem:\n  read:\n    - /a/${tmp}\n", 5, "only at the start"},
		{"other user", "version: 0\nextends: [base]\nfilesystem: {read: [~bob/x]}\n", 3, "another user"},
		{"trailing slash", "version: 0\nextends: [base]\nfilesystem: {read: [/a/]}\n", 3, "trailing"},
		{"url host", "version: 0\nextends: [base]\nnetwork: {allow: ['https://example.com']}\n", 3, "without a scheme"},
		{"loopback port", "version: 0\nextends: [base]\nnetwork: {allow: [localhost]}\n", 3, "needs a port"},
		{"inner wildcard host", "version: 0\nextends: [base]\nnetwork: {allow: ['api.*.com']}\n", 3, "first label"},
		{"env name", "version: 0\nextends: [base]\nenv: {pass: ['A B']}\n", 3, "variable name"},
		{"credential pattern", "version: 0\nextends: [base]\nenv: {credentials: ['ANTHROPIC_*']}\n", 3, "whole names, without *"},
		{"credential not removed", "version: 0\nextends: [base]\nenv: {credentials: [GOFLAGS]}\n", 3, "list it under env.pass"},
		{"credential set", "version: 0\nextends: [base]\nenv:\n  credentials: [OPENAI_API_KEY]\n  set: {OPENAI_API_KEY: x}\n", 4, "only from asbx's own environment"},
		{"tab", "version: 0\nfilesystem:\n\tread: []\n", 3, "tabs"},
	}
	for _, tt := range tests {
		_, err := tryLoad(t, tt.text)
		if err == nil {
			t.Errorf("%s: accepted", tt.name)
			continue
		}
		if !strings.Contains(err.Error(), tt.msg) {
			t.Errorf("%s: error %q does not mention %q", tt.name, err, tt.msg)
		}
		var pe *Error
		if tt.line > 0 && (!errors.As(err, &pe) || pe.Origin.Line != tt.line || pe.Origin.Col < 1) {
			t.Errorf("%s: error %q should point at line %d", tt.name, err, tt.line)
		}
	}
}

func TestExtendsLoop(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.yaml"), []byte("version: 0\nextends: [./b.yaml]\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "b.yaml"), []byte("version: 0\nextends: [./a.yaml]\n"), 0o644)
	if _, err := (Loader{}).Load(filepath.Join(dir, "a.yaml")); err == nil || !strings.Contains(err.Error(), "loop") {
		t.Fatalf("error = %v, want a loop error", err)
	}
}

// env.credentials gathers whole names from presets, files, and overlays.
func TestEnvCredentials(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nenv: {credentials: [CLAUDE_CODE_OAUTH_TOKEN, CLAUDE_CODE_OAUTH_TOKEN]}\n",
		"version: 0\nenv: {credentials: [OPENAI_API_KEY]}\n")
	if want := []string{"CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY"}; !slices.Equal(p.EnvCredentials, want) {
		t.Errorf("got %v, want %v", p.EnvCredentials, want)
	}
	for name, want := range map[string]bool{"ANTHROPIC_API_KEY": true, "CLAUDE_CODE_OAUTH_TOKEN": true, "GH_TOKEN": true, "CLAUDE_CONFIG_DIR": false, "HOME": false} {
		if ProviderVariable(name) != want {
			t.Errorf("ProviderVariable(%s) = %v", name, !want)
		}
	}
}

func TestEnvSetExpandsVariables(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nenv:\n  set:\n    GOFLAGS: -mod=mod\n    CACHE: ${tmp}/cache\n    N: 3\n")
	want := []EnvVar{{"GOFLAGS", "-mod=mod"}, {"CACHE", "/private/tmp/run/cache"}, {"N", "3"}}
	if !slices.Equal(p.EnvSet, want) {
		t.Fatalf("got %v, want %v", p.EnvSet, want)
	}
}

func TestUsage(t *testing.T) {
	p := load(t, `version: 0
extends: [base]
filesystem:
  read: [/a/**, /a/b/**, /never/**, /once/**]
`)
	read := func(paths ...string) (out []event.Event) {
		for _, x := range paths {
			out = append(out, event.Event{Kind: event.FSRead, Target: x})
		}
		return out
	}
	type use struct{ needed, matched []bool }
	got := map[string]use{}
	for _, events := range [][]event.Event{read("/a/x", "/a/b/y"), read("/a/x", "/once/z")} {
		n := NewUse(len(p.AllowRules()))
		n.Add(p, events)
		for i, r := range p.AllowRules() {
			u := got[r.Text]
			got[r.Text] = use{append(u.needed, n.Needed()[i]), append(u.matched, n.Matched()[i])}
		}
	}
	for text, want := range map[string]use{
		"/a/**":     {[]bool{true, true}, []bool{true, true}},
		"/a/b/**":   {[]bool{false, false}, []bool{true, false}}, // /a/** covers it
		"/never/**": {[]bool{false, false}, []bool{false, false}},
		"/once/**":  {[]bool{false, true}, []bool{false, true}},
	} {
		if g := got[text]; !slices.Equal(g.needed, want.needed) || !slices.Equal(g.matched, want.matched) {
			t.Errorf("%s: needed %v matched %v, want %v %v", text, g.needed, g.matched, want.needed, want.matched)
		}
	}
}

// Rules can cover for each other, so not everything that is unneeded on its own
// can go at once.
func TestSpareRules(t *testing.T) {
	p := load(t, `version: 0
extends: [base]
filesystem:
  read: [/a/x, /a/*, /twin/x, /tw*/x]
  write: [~/go, ~/go/bin, ~/go/pkg/**, ~/lone]
`)
	u := NewUse(len(p.AllowRules()))
	u.Add(p, []event.Event{
		{Kind: event.FSRead, Target: "/a/x"}, {Kind: event.FSRead, Target: "/a/y"}, {Kind: event.FSRead, Target: "/twin/x"},
		{Kind: event.FSWrite, Target: p.Dirs.Home + "/go", RawOp: event.OpCreate}, // on the way to ~/go/pkg
		{Kind: event.FSWrite, Target: p.Dirs.Home + "/go/pkg/m", RawOp: event.OpCreate},
		{Kind: event.FSWrite, Target: p.Dirs.Home + "/lone", RawOp: event.OpCreate},
		{Kind: event.FSWrite, Target: p.Dirs.Home + "/go/bin", RawOp: event.OpCreate},
	})
	spare := u.Spare(func(int) bool { return true })
	var got []string
	twins := 0
	for i, r := range p.AllowRules() {
		switch {
		case r.Text == "/twin/x" || r.Text == "/tw*/x":
			if spare[i] {
				twins++
			}
		case spare[i]:
			got = append(got, r.Text)
		}
	}
	if want := []string{"/a/x", "~/go"}; !slices.Equal(got, want) || twins != 1 {
		t.Errorf("spare: %v and %d of the twins, want %v and one", got, twins, want)
	}
	if none := u.Spare(func(int) bool { return false }); slices.Contains(none, true) {
		t.Error("a rule that is no candidate was picked")
	}
}

// A guarded place opens only to a rule that names it: one that covers nothing
// but the place and what lies below it (docs/policy-reference.md, "The guarded list").
func TestGuardedOpensOnlyToRulesThatNameIt(t *testing.T) {
	gh := "/Users/dev/.config/gh/hosts.yml"
	for _, c := range []struct {
		rule  string
		allow bool
	}{
		{"~/.config/**", false},
		{"~/**", false},
		{"~/.config/*/hosts.yml", false},
		{"~/.config/g*/**", false},
		{"~/.config/gh/**", true},
		{"~/.config/gh/hosts.yml", true},
		{"~/.config/gh/*.yml", true},
	} {
		p := load(t, "version: 0\nextends: [base]\nfilesystem: {read: ['"+c.rule+"']}\n")
		d := Decide(p, event.Event{Kind: event.FSRead, Target: gh})
		if d.Allow != c.allow {
			t.Errorf("read %s under %s: %+v, want allow=%v", gh, c.rule, d, c.allow)
		}
		if !d.Allow && (d.Reason != ByGuard || d.Note == "") {
			t.Errorf("read %s under %s: %+v, want a guarded denial with a note", gh, c.rule, d)
		}
	}
	p := load(t, `version: 0
extends: [base]
filesystem:
  read: [~/.config/gh/hosts.yml, "~/Library/**"]
  write: ["~/**", ~/.vimrc, ~/.cargo/credentials.toml]
  deny: [~/.config/gh/config.yml]
`)
	check(t, p, []want{
		{event.FSRead, "/Users/dev/.config/gh", true, ByAllow},            // a directory that leads there
		{event.FSRead, "/Users/dev/.config/gh/config.yml", false, ByDeny}, // a deny still wins
		{event.FSRead, "/Users/dev/.config/gh/other.yml", false, ByGuard},
		{event.FSRead, "/Users/dev/.npmrc", false, ByGuard},
		{event.FSWrite, "/Users/dev/.npmrc", false, ByGuard},
		{event.FSRead, "/Users/dev/.zshrc", true, ByAllow},
		{event.FSRead, "/Users/dev/.vim/vimrc", true, ByAllow}, // guarded against writes only
		{event.FSWrite, "/Users/dev/.vim/vimrc", false, ByGuard},
		{event.FSWrite, "/Users/dev/.vimrc", true, ByAllow},
		{event.FSWrite, "/Users/dev/.cargo/credentials.toml", true, ByAllow},
		{event.FSRead, "/Users/dev/.cargo/credentials", false, ByGuard},
		{event.FSWrite, "/Users/dev/.cargo/env", true, ByAllow},
		{event.FSRead, "/Users/dev/Library/Containers/com.apple.Notes/x", false, ByGuard},
		{event.FSRead, "/Users/dev/Library/Preferences/com.example.plist", true, ByAllow},
		{event.FSWrite, "/Users/dev/Library/Preferences/com.example.plist", false, ByGuard},
		{event.FSRead, "/Users/dev/Documents/taxes.pdf", false, ByGuard},
		{event.FSRead, "/Users/dev/.yarnrc.yml", false, ByGuard},
		{event.FSRead, "/Users/dev/.composer/auth.json", false, ByGuard},
		{event.FSRead, "/Users/dev/.composer/composer.json", true, ByAllow},
		{event.FSRead, "/Users/dev/Library/Application Support/Claude/claude_desktop_config.json", true, ByAllow},
		{event.FSWrite, "/Users/dev/Library/Application Support/Claude/claude_desktop_config.json", false, ByGuard},
		{event.FSRead, "/Users/dev/.docker/config.json", false, ByFloor}, // the floor inside a guarded place
		{event.FSRead, "/Volumes/Backup/x", false, ByGuard},
	})
}

// A place inside another one must be named itself: naming the outer one does
// not open it.
func TestGuardedInnermostDecides(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nfilesystem: {write: ['~/.cargo/**', '~/.docker/**']}\n")
	check(t, p, []want{
		{event.FSWrite, "/Users/dev/.docker/contexts/x", true, ByAllow},
		{event.FSWrite, "/Users/dev/.cargo/bin/tool", false, ByGuard},
		{event.FSWrite, "/Users/dev/.cargo/registry/x", false, ByGuard},
		{event.FSRead, "/Users/dev/.cargo/bin/tool", true, ByAllow},
	})
}

func TestGuardedHiddenHome(t *testing.T) {
	d := Dirs{Home: "/private/tmp/run/home", RealHome: "/Users/dev", Workspace: "/Users/dev/proj", Tmp: "/private/tmp/run"}
	doc, err := Loader{Presets: testPresets}.Load(write(t, "policy.yaml", `version: 0
extends: [base]
home: {mode: throwaway}
filesystem:
  read: ["${realhome}/.config/**", "${realhome}/.npmrc", "/Users/dev/.pypirc", "~/.config/gh/**"]
`))
	if err != nil {
		t.Fatal(err)
	}
	p, err := Resolver{Dirs: d}.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	check(t, p, []want{
		{event.FSRead, "/Users/dev/.config/tool/x", true, ByAllow},
		{event.FSRead, "/Users/dev/.config/gh/hosts.yml", false, ByGuard},
		{event.FSRead, "/Users/dev/.npmrc", true, ByAllow},
		{event.FSRead, "/Users/dev/.pypirc", false, ByGuard}, // written without ${realhome}
		{event.FSRead, "/private/tmp/run/home/.config/gh/hosts.yml", true, ByAllow},
	})
}

// The profile closes a place after every place that holds it. That works only
// if two entries either hold one another or do not meet.
func TestGuardedListIsLaminar(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\n")
	for i, a := range p.Guarded {
		for j, b := range p.Guarded {
			if i == j || a.Path.Covers(b.Path) || b.Path.Covers(a.Path) {
				continue
			}
			for _, sample := range samples(b.Path) {
				if a.Path.Match(sample) {
					t.Errorf("%s and %s meet at %s, but neither holds the other", a.Text, b.Text, sample)
				}
			}
		}
		for _, o := range p.Guarded[:i] {
			if a.Path.Covers(o.Path) && !o.Path.Covers(a.Path) {
				t.Errorf("%s comes after %s, which it holds", a.Text, o.Text)
			}
		}
	}
}

// samples returns paths that a pattern matches: itself with each wildcard
// filled in, and places below it.
func samples(p glob.Pattern) []string {
	text := strings.NewReplacer("/**", "/x/y", "*", "x").Replace(p.String())
	return []string{text, text + "/z", strings.TrimSuffix(strings.Replace(p.String(), "/**", "", 1), "*")}
}

// A guarded place that holds a home would close the whole home to wide rules.
func TestGuardedLeavesOutPlacesThatHoldAHome(t *testing.T) {
	d := Dirs{Home: "/Volumes/Ext/Users/dev", RealHome: "/Volumes/Ext/Users/dev", Workspace: "/Volumes/Ext/Users/dev/proj", Tmp: "/private/tmp/run"}
	p, err := Resolver{Dirs: d}.Resolve(&Document{})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range p.Guarded {
		if g.Text == "/Volumes/**" {
			t.Errorf("%s is guarded, and it holds the home", g.Path)
		}
	}
	if !slices.ContainsFunc(p.Guarded, func(g FloorRule) bool { return g.Path.String() == "/Volumes/Ext/Users/dev/Documents/**" }) {
		t.Error("the personal places of the home are not guarded")
	}
}

// The built-in default of asbx run: a throwaway home, writes in the workspace,
// and no agent may change the settings that any agent acts on later.
func TestBuiltinDefault(t *testing.T) {
	dirs := Dirs{Home: "/private/tmp/asbx-home-1", RealHome: "/Users/dev", Workspace: "/Users/dev/proj", Tmp: "/private/tmp/run"}
	doc, err := Loader{Presets: presets.FS}.LoadBuiltin([]string{"default", "agent/opencode"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := Resolver{Dirs: dirs}.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !p.ThrowawayHome {
		t.Error("the default keeps the real home")
	}
	check(t, p, []want{
		{event.FSWrite, "/Users/dev/proj/main.go", true, ByAllow},
		{event.FSWrite, "/Users/dev/proj/.mcp.json", false, ByDeny},
		{event.FSWrite, "/Users/dev/proj/.claude/settings.json", false, ByDeny},
		{event.FSWrite, "/Users/dev/proj/.cursor/mcp.json", false, ByDeny},
		{event.FSWrite, "/Users/dev/proj/opencode.json", false, ByDeny},
		{event.FSRead, "/private/tmp/asbx-home-1/.gitconfig", true, ByAllow},
		{event.FSWrite, "/private/tmp/asbx-home-1/.gitconfig", false, ByFloor},
		{event.FSWrite, "/private/tmp/asbx-home-1/.local/share/opencode/log", true, ByAllow},
		{event.FSRead, "/Users/dev/.gitconfig", false, ByDeny},
		{event.FSRead, "/Users/dev/.ssh/id_ed25519", false, ByFloor},
		{event.NetConnect, "example.com:443", false, ByDefault},
	})

	// An overlay has the last word, as after a policy file.
	overlay := write(t, "overlay.yaml", "version: 0\nextends: [toolchain/go]\nhome: {mode: real}\n")
	doc, err = Loader{Presets: presets.FS}.LoadBuiltin([]string{"default"}, overlay)
	if err != nil {
		t.Fatal(err)
	}
	if doc.HomeMode.Value != "real" || !slices.ContainsFunc(doc.NetAllow, func(r Text) bool { return r.Value == "proxy.golang.org" }) {
		t.Errorf("the overlay did not apply: home %s, hosts %v", doc.HomeMode.Value, doc.NetAllow)
	}
}
