package generate

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// A recording does not have the settings of a preset, so it shows the program at
// the places that these settings move it away from.
func TestGenerateLeavesOutWhatIsNotNeeded(t *testing.T) {
	presets := document(t, basePolicy+"filesystem: {write: ['${state}/go/**'], not_needed: [~/go/pkg/**]}\nplatform: {macos: {not_needed: [com.apple.trustd.agent]}}\n")
	d, err := Generate(presets, []string{"base"}, inputs(observed(`
		write ~/go/pkg/mod/x
		write ~/go/pkg/sumdb/x
		mach com.apple.trustd.agent
		read ~/go/other`)), setting("default"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := rulesOf(d.Rules), []string{"read ~/go/other"}; !slices.Equal(got, want) || len(d.Notes) > 0 {
		t.Errorf("got %v with notes %v, want %v and no notes", got, d.Notes, want)
	}
}

// Each case is one thing PLAN.md M4 asks of the generator.
func TestGenerateRules(t *testing.T) {
	for _, c := range []struct {
		name    string
		setting string // default if empty
		traces  []string
		want    []string
	}{
		{name: "variables replace the run's directories", traces: []string{`
			read ${workspace}/main.go
			write ${tmp}/x
			read ~/.gitconfig
			read /opt/tool/config`},
			want: []string{"read ${workspace}/**", "read ~/.gitconfig", "read /opt/tool/config"}},
		{name: "presets are left out", traces: []string{`
			read /usr/lib/libz.dylib
			read /private/etc/hosts
			write /dev/null
			run /bin/ls`},
			want: []string{}},
		{name: "write only where something was written", traces: []string{`
			read ${workspace}/main.go
			read ~/.config/tool/config.json`},
			want: []string{"read ${workspace}/**", "read ~/.config/tool/config.json"}},
		{name: "a write rule makes the read rule unnecessary", traces: []string{`
			read ${workspace}/main.go
			write ${workspace}/main.go`},
			want: []string{"write ${workspace}/**"}},
		{name: "many siblings become the directory", traces: []string{`
			read ~/.config/tool/a.json
			read ~/.config/tool/b.json
			read ~/.config/tool/themes/dark.json`},
			want: []string{"read ~/.config/tool/**"}},
		{name: "listing a directory counts as one entry", traces: []string{`
			read ~/.config/tool
			read ~/.config/tool/a.json
			read ~/.config/tool/b.json`},
			want: []string{"read ~/.config/tool/**"}},
		{name: "two siblings stay apart", traces: []string{`
			read ~/.config/tool/a.json
			read ~/.config/tool/b.json`},
			want: []string{"read ~/.config/tool/a.json", "read ~/.config/tool/b.json"}},
		{name: "loose collapses two", setting: "loose", traces: []string{`
			read ~/.config/tool/a.json
			read ~/.config/tool/b.json`},
			want: []string{"read ~/.config/tool/**"}},
		{name: "tight keeps three apart", setting: "tight", traces: []string{`
			read ~/.config/tool/a.json
			read ~/.config/tool/b.json
			read ~/.config/tool/c.json`},
			want: []string{"read ~/.config/tool/a.json", "read ~/.config/tool/b.json", "read ~/.config/tool/c.json"}},
		{name: "never above a ceiling", traces: []string{`
			read ~/.a
			read ~/.b
			read ~/.c
			read ~/.d
			read ~/Library/One/x
			read ~/Library/Two/x
			read ~/Library/Three/x
			read ~/Library/Four/x
			read /Users/dev/.config/p/x
			read /Users/dev/.config/q/x
			read /Users/dev/.config/r/x
			read /opt/a
			read /opt/b
			read /opt/c`},
			want: []string{"read ~/.a", "read ~/.b", "read ~/.c", "read ~/.config/p/x", "read ~/.config/q/x", "read ~/.config/r/x", "read ~/.d",
				"read ~/Library/Four/x", "read ~/Library/One/x", "read ~/Library/Three/x", "read ~/Library/Two/x",
				"read /opt/a", "read /opt/b", "read /opt/c"}},
		{name: "never across a sensitive path", traces: []string{`
			read ~/.local/share/fish/a.fish
			read ~/.local/share/fish/b.fish
			read ~/.local/share/fish/c.fish`},
			want: []string{"read ~/.local/share/fish/a.fish", "read ~/.local/share/fish/b.fish", "read ~/.local/share/fish/c.fish"}},
		{name: "a write-only entry of the list does not stop reads", traces: []string{`
			read ~/.config/fish/a.fish
			read ~/.config/fish/b.fish
			read ~/.config/fish/c.fish`},
			want: []string{"read ~/.config/fish/**"}},
		{name: "a program's own state directory", traces: []string{`
			write ~/.cache/tool/models.json
			write ~/.local/share/tool/log/today.log
			write ~/Library/Caches/tool-build/3f/3f786850e387550fdab836ed7e6dc881de23001b-a`},
			want: []string{"write ~/.cache/tool/**", "write ~/.local/share/tool/**", "write ~/Library/Caches/tool-build/**"}},
		{name: "config is not state", traces: []string{`write ~/.config/tool/a.json`},
			want: []string{"write ~/.config/tool/a.json"}},
		{name: "volatile names", setting: "tight", traces: []string{`
			write ~/.toolx/_logs/2026-12-30T04_33_00_123Z-debug-0.log
			write ~/.toolx/_cacache/index-v5/3f/78/6850e387550fdab836ed7e6dc881de23001b
			write ~/.toolx/_cacache/tmp/1a2b3c4d
			write ~/.tool/sessions/0f2b8c9e-1d5a-4c3b-9e8f-7a6b5c4d3e2f/turn.json
			read /private/var/folders/x7/qz3k9d2m4n5p6r7s8t9v0w1y2z3a4b5c0000gn/C/tool/x`},
			want: []string{"read /private/var/folders/*/*/C/tool/x", "write ~/.tool/sessions/**", "write ~/.toolx/_cacache/index-v5/**", "write ~/.toolx/_cacache/tmp/**",
				"write ~/.toolx/_logs/*-debug-0.log"}},
		{name: "a random name directly in the home stays exact", traces: []string{`read ~/0f2b8c9e-1d5a-4c3b-9e8f-7a6b5c4d3e2f`},
			want: []string{"read ~/0f2b8c9e-1d5a-4c3b-9e8f-7a6b5c4d3e2f"}},
		{name: "atomic writes and their temporary files", traces: []string{`
			write ~/.tool.json.tmp.4711.1767070000000
			unlink ~/.tool.json.tmp.4711.1767070000000
			write ~/.tool.json
			write ~/.other.json.lock
			write ~/.other.json
			write ~/.lonely.tmp-abc123`},
			want: []string{"write ~/.lonely.tmp-*", "write ~/.other.json*", "write ~/.tool.json*"}},
		{name: "databases bring their siblings", traces: []string{`write ~/.config/tool/state.db`},
			want: []string{"write ~/.config/tool/state.db*"}},
		{name: "directories named after the workspace", setting: "tight", traces: []string{`write ~/.tool/projects/-Users-dev-proj/memory.md`},
			want: []string{"write ~/.tool/projects/**"}},
		{name: "directories of programs are never writable as a whole", traces: []string{`
			write ~/.tool/bin/a
			write ~/.tool/bin/b
			write ~/.tool/bin/c`},
			want: []string{"write ~/.tool/bin/a", "write ~/.tool/bin/b", "write ~/.tool/bin/c"}},
		{name: "never a place of the guarded list", traces: []string{`
			write ~/go/bin/a
			write ~/go/pkg/mod/x
			read ~/.npmrc
			read /Volumes/disk/a
			write ~/.vimrc
			read ~/.vimrc
			read ~/.config/gh/hosts.yml
			read ~/.config/tool/a`},
			want: []string{"read ~/.config/tool/a", "read ~/.vimrc"}},
		{name: "names that differ between runs only in a number", traces: []string{
			`write ~/.config/tool/server-812.log`, `write ~/.config/tool/server-934.log`},
			want: []string{"write ~/.config/tool/server-*.log"}},
		{name: "names a pattern cannot say", traces: []string{"read ~/.odd/a${b}**c\nread ~/.odd/tab\there"},
			want: []string{"read ~/.odd/a*{b}*c", "read ~/.odd/tab*here"}},

		{name: "hosts stay exact", traces: []string{`
			host api.example.com:443
			host files.example.com:443
			host plain.example.com:80`},
			want: []string{"net api.example.com", "net files.example.com", "net plain.example.com:80"}},
		{name: "many subdomains collapse", traces: []string{`
			host a.cdn.example.com:443
			host b.cdn.example.com:443
			host c.cdn.example.com:443
			host d.cdn.example.com:443
			host e.cdn.example.com:443
			host example.com:443`},
			want: []string{"net *.cdn.example.com", "net example.com"}},
		{name: "never under a domain that anyone can join", setting: "loose", traces: []string{`
			host a.github.io:443
			host b.github.io:443
			host c.github.io:443
			host a.co.uk:443
			host b.co.uk:443
			host c.co.uk:443
			host a.s3.eu-west-1.amazonaws.com:443
			host b.s3.eu-west-1.amazonaws.com:443
			host c.s3.eu-west-1.amazonaws.com:443`},
			want: []string{"net a.co.uk", "net a.github.io", "net a.s3.eu-west-1.amazonaws.com", "net b.co.uk", "net b.github.io", "net b.s3.eu-west-1.amazonaws.com",
				"net c.co.uk", "net c.github.io", "net c.s3.eu-west-1.amazonaws.com"}},
		{name: "ports the run opened", traces: []string{"listen 0\nlisten 51234\nconnect 51234"},
			want: []string{"net localhost:*"}},
		{name: "a fixed port somebody else opened later", traces: []string{"connect 11434"},
			want: []string{"net localhost:11434"}},
		{name: "sockets the run opened", traces: []string{"bind ${tmp}/ipc-123456/s\nsocket ${tmp}/ipc-123456/s"},
			want: []string{"net unix:${tmp}/**"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var traces []*event.Trace
			for _, lines := range c.traces {
				traces = append(traces, observed(lines))
			}
			set := c.setting
			if set == "" {
				set = "default"
			}
			d := draft(t, setting(set), traces...)
			if got := rulesOf(d.Rules); !slices.Equal(got, c.want) {
				t.Errorf("got  %q\nwant %q", got, c.want)
			}
			for _, trace := range traces {
				if no, _ := refused(resolved(t, d.YAML(), trace), trace); len(no) > 0 {
					t.Errorf("the draft denies %v", no)
				}
			}
		})
	}
}

// What cannot or should not be granted goes to the review notes with its
// evidence, and never into the policy.
func TestGenerateNotes(t *testing.T) {
	trace := observed(`
		read ~/.ssh/id_ed25519 | ssh | denied
		read ~/.ssh/config | ssh | denied
		write ${workspace}/.git/hooks/pre-commit | sh | denied
		write ~/.cache/tool/a | node | denied
		write ~/.cache/tool/b | node | denied
		write ~/.tool.json.tmp.123456 | node | denied
		connect 22 | ssh | denied
		connect 5432 | node | denied
		host 192.0.2.7:443
		host [2001:db8::7]:443
		socket /private/var/run/docker.sock | docker | denied
		socket /private/var/run/mDNSResponder | node | denied
		mach com.apple.coreservices.launchservicesd | node
		mach com.apple.logd | node
		read ${workspace}/x
		listen 51234`)
	trace.BusyPorts = []int{5432}
	trace.Records = append(trace.Records, event.Record{RawOp: event.OpProxyPaid, Arg: "api.anthropic.com:443", Verdict: event.Deny, Proc: "proxy", Count: 3},
		event.Record{RawOp: event.OpProxyLocal, Arg: "rebind.example.com:443", Verdict: event.Deny, Proc: "proxy", Count: 1},
		event.Record{RawOp: event.OpProxyConnect, Arg: "fronted.example.com:443", Verdict: event.Allow, Proc: "proxy", Count: 1},
		event.Record{RawOp: event.OpProxyHandshake, Arg: "fronted.example.com:443", Verdict: event.Deny, Proc: "proxy", Count: 1})
	o := setting("default")
	o.Baseline = func(op, arg string) bool { return arg == "com.apple.logd" }
	d := draft(t, o, trace)

	// The host of the refused handshake was reached, so it is proposed; the
	// note says what the handshake named instead.
	if got, want := rulesOf(d.Rules), []string{"read ${workspace}/**", "net fronted.example.com", "net localhost:*"}; !slices.Equal(got, want) {
		t.Errorf("rules %q, want %q", got, want)
	}
	for title, want := range map[string][]string{
		"On the built-in sensitive list": {"connect to unix:/private/var/run/docker.sock (denied): /**/docker*.sock", "read ~/.ssh/config (denied): ~/.ssh/**", "read ~/.ssh/id_ed25519 (denied): ~/.ssh/**", "write ${workspace}/.git/hooks/pre-commit (denied): /**/*.git/hooks/**"},
		"Denied while recording":         {"filesystem.write: ~/.cache/tool/**", "filesystem.write: ~/.tool.json*"},
		"Direct connections":             {"connect to direct:22 (denied)"},
		"Loopback ports that belong":     {"connect to localhost:5432 (denied)"},
		"Addresses instead of":           {"connect to 192.0.2.7:443", "connect to [2001:db8::7]:443"},
		"Unix sockets":                   {"connect to unix:/private/var/run/mDNSResponder (denied): the system's name lookups"},
		"System operations":              {"mach-lookup com.apple.coreservices.launchservicesd  ["},
		"Refused paid":                   {"connect to api.anthropic.com:443"},
		"Public names that lead":         {"connect to rebind.example.com:443"},
		"Tunnels whose handshake":        {"connect to fronted.example.com:443 (denied)"},
		"Local ports":                    {"seen: localhost:51234"},
	} {
		got := noteItems(d.Notes, title)
		if len(got) != len(want) {
			t.Errorf("%s: %q, want %q", title, got, want)
			continue
		}
		for i := range want {
			if !strings.HasPrefix(got[i], want[i]) {
				t.Errorf("%s: %q, want %q", title, got[i], want[i])
			}
			if !strings.Contains(got[i], "event") && title != "Local ports" {
				t.Errorf("%s: %q has no evidence", title, got[i])
			}
		}
	}
	if strings.Contains(d.YAML(), "ssh") || strings.Contains(d.YAML(), "docker") {
		t.Errorf("the draft mentions something it must not grant:\n%s", d.YAML())
	}
	if strings.Contains(d.Review(), "com.apple.logd") {
		t.Error("what the baseline allows is not worth a note")
	}
}

func TestGenerateSaysWhatIsWide(t *testing.T) {
	d := draft(t, setting("default"), observed(`
		read ~/.tool/settings.json
		write ~/.tool/a
		write ~/.tool/b
		write ~/.tool/c
		read ~/Library/Keychains/login.keychain-db | security
		read ~/.local/share/agent/auth.json
		read ~/.npmrc
		read ~/.config/tokenizer/config.json
		read ~/0f2b8c9e1d5a4c3b9e8f`))
	if got := noteItems(d.Notes, "Entries that reach"); len(got) != 1 || !strings.Contains(got[0], "~/.tool/**, severity medium") {
		t.Errorf("wide entries: %q", got)
	}
	if got := noteItems(d.Notes, "Files that were only read"); !slices.Equal(got, []string{"~/.tool/settings.json"}) {
		t.Errorf("read-only files: %q", got)
	}
	if got, want := noteItems(d.Notes, "Files that may hold"), []string{"~/.local/share/agent/auth.json by node"}; !slices.Equal(got, want) {
		t.Errorf("credentials: %q, want %q", got, want)
	}
	if got := noteItems(d.Notes, "On the built-in guarded list"); len(got) != 1 || !strings.HasPrefix(got[0], "read ~/.npmrc: ~/.npmrc") {
		t.Errorf("~/.npmrc is on the guarded list: %q", got)
	}
	if got := noteItems(d.Notes, "On the built-in"); len(got) != 1 || !strings.HasPrefix(got[0], "read ~/Library/Keychains/login.keychain-db: ~/Library/Keychains/**") {
		t.Errorf("the keychain is on the sensitive list: %q", got)
	}
	if got := noteItems(d.Notes, "Names that may change"); len(got) != 1 {
		t.Errorf("names that may change: %q", got)
	}
}

func TestGenerateEnvironment(t *testing.T) {
	trace := observed(`read ${workspace}/x`)
	trace.EnvNames = []string{"PATH", "LC_ALL", "EDITOR", "GOFLAGS", "HTTPS_PROXY", "TMPDIR", "AGENT_CONFIG_DIR", "AGENT_API_KEY",
		"GITHUB_TOKEN", "SSH_AUTH_SOCK", "DATABASE_URL", "GIT_AUTHOR_NAME", "WEIRD", "SSL_CERT_FILE", "GIT_SSL_CAINFO"}
	d := draft(t, setting("default"), trace)
	if want := []string{"AGENT_CONFIG_DIR", "EDITOR", "GOFLAGS"}; !slices.Equal(d.EnvPass, want) {
		t.Errorf("passed %q, want %q", d.EnvPass, want)
	}
	if got, want := noteItems(d.Notes, "Variables that look"), []string{"AGENT_API_KEY", "DATABASE_URL", "GITHUB_TOKEN", "SSH_AUTH_SOCK"}; !slices.Equal(got, want) {
		t.Errorf("secrets %q, want %q", got, want)
	}
	if got, want := noteItems(d.Notes, "Other variables"), []string{"GIT_AUTHOR_NAME WEIRD"}; !slices.Equal(got, want) {
		t.Errorf("others %q, want %q", got, want)
	}
}

// Evidence names every process, also those that Trace.Events drops when it
// merges.
func TestEvidence(t *testing.T) {
	a := observed("read ~/.gitconfig | git\nread ~/.gitconfig | node\nread ~/.gitconfig | git")
	b := observed("read ~/.gitconfig | gh")
	c := observed("read ${workspace}/x | cat")
	yaml := draft(t, setting("default"), a, b, c).YAML()
	if want := "- ~/.gitconfig  # 2 events in 2 of 3 traces by gh, git, node\n"; !strings.Contains(yaml, want) {
		t.Errorf("want %q in\n%s", want, yaml)
	}
}

// With exec.default deny, programs need entries, and they stay exact.
func TestGenerateExec(t *testing.T) {
	doc := document(t, "version: 0\nextends: [base]\nexec: {default: deny, allow: [/bin/**]}\n")
	d, err := Generate(doc, []string{"base"}, inputs(observed(`
		run /bin/sh
		run /usr/bin/git
		run /usr/bin/make
		run /usr/bin/env
		run ${tmp}/go-build123456/b001/x.test`)), setting("default"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"exec ${tmp}/**", "exec /usr/bin/env", "exec /usr/bin/git", "exec /usr/bin/make"}
	if got := rulesOf(d.Rules); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The directory that holds the workspace holds the author's other projects too.
func TestGenerateStaysOutOfOtherProjects(t *testing.T) {
	dirs := devDirs
	dirs.Workspace = "/Users/dev/repos/proj"
	d := draft(t, setting("loose"), traceOf("observe", dirs, "read ~/repos/a/x\nread ~/repos/b/x\nread ~/repos/c/x\nread ~/repos/c/y\nread ~/repos"))
	want := []string{"read ~/repos/a/x", "read ~/repos/b/x", "read ~/repos/c/**"}
	if got := rulesOf(d.Rules); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A path that is not resolved cannot be judged, so it is a note.
func TestGenerateUnresolvedPath(t *testing.T) {
	d := draft(t, setting("default"), observed("read ${workspace}/../x"))
	if items := noteItems(d.Notes, "Events no rule can cover"); len(d.Rules) != 0 || len(items) != 1 {
		t.Errorf("rules %v, notes %v", d.Rules, d.Notes)
	}
}

// Runs in different places meet in the same variables, and a relocated home is
// told apart from the real one.
func TestGenerateAcrossDirectories(t *testing.T) {
	lines := "write ~/.cache/tool/x\nread ${workspace}/a\nread ${realhome}/bin/agent\nread ${workspace}/../../go.mod"
	at := func(cell string) policy.Dirs {
		root := "/private/tmp/cell-" + cell
		return policy.Dirs{Home: root + "/run/home", RealHome: "/Users/dev", Workspace: root + "/run/ws", Tmp: root + "/tmp"}
	}
	a, b := traceOf("observe", at("4711001"), lines), traceOf("observe", at("4822002"), lines)
	for _, trace := range []*event.Trace{a, b} {
		for i := range trace.Records {
			trace.Records[i].Arg = strings.Replace(trace.Records[i].Arg, "/run/ws/../..", "", 1)
		}
	}
	d := draft(t, setting("default"), a, b)
	want := []string{"read ${workspace}/**", "read ${realhome}/bin/agent", "read /private/tmp/cell-*/go.mod", "write ~/.cache/tool/**"}
	if got := rulesOf(d.Rules); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Even if a run was allowed to use a path on the sensitive list, and its
// neighbors ask for the whole directory, no rule reaches it. Entries such as
// /**/.env lie below every directory, so for them it is enough that no rule is
// aimed at one: a policy denies them inside a directory it grants.
func TestGenerateNeverEmitsASensitivePath(t *testing.T) {
	floor := resolved(t, basePolicy, observed("")).Floor
	if len(floor) < 20 {
		t.Fatalf("only %d entries on the list", len(floor))
	}
	for _, f := range floor {
		path := strings.NewReplacer("/**/", "/Users/dev/elsewhere/", "/**", "/x/y", "*", "z").Replace(f.Path.String())
		var lines strings.Builder
		for _, op := range []string{"read", "write"} {
			fmt.Fprintf(&lines, "%s %s | tool\n", op, path)
			for i := range 9 {
				fmt.Fprintf(&lines, "%s %s/neighbor%c/data | tool\n", op, filepath.Dir(path), 'a'+i)
			}
		}
		trace := observed(lines.String())
		for name := range Settings {
			d := draft(t, setting(name), trace)
			p := resolved(t, d.YAML(), trace)
			for _, r := range slices.Concat(p.Read, p.Write) {
				if f.WriteOnly && r.Section != "filesystem.write" || r.Origin.File == "preset:base" || strings.HasPrefix(r.Text, workspace) {
					continue
				}
				everywhere := strings.HasPrefix(f.Text, "/**/")
				if everywhere && f.Path.Covers(r.Path) || !everywhere && r.Path.Match(path) {
					t.Errorf("%s: %s reaches %s", name, r, path)
				}
			}
			for op, kind := range map[string]event.Kind{"file-read-data": event.FSRead, "file-write-data": event.FSWrite} {
				if kind == event.FSRead && f.WriteOnly {
					continue
				}
				if policy.Decide(p, event.Event{Kind: kind, RawOp: op, Target: path}).Allow {
					t.Errorf("%s: %s %s is allowed", name, kind, path)
				}
			}
			if got := strings.Join(noteItems(d.Notes, "On the built-in"), "\n"); !strings.Contains(got, "by tool") {
				t.Errorf("%s: %s is not in the review notes: %q", name, path, got)
			}
		}
	}
}

// A workspace may lie in a guarded place. The rule for it names the place and
// opens only the workspace.
func TestGenerateWorkspaceInAGuardedPlace(t *testing.T) {
	d := devDirs
	d.Workspace = "/Users/dev/Documents/proj"
	trace := traceOf("observe", d, `
		read ${workspace}/main.go
		write ${workspace}/out.txt
		read ~/Documents/taxes.pdf`)
	dr := draft(t, setting("default"), trace)
	got := rulesOf(dr.Rules)
	if want := []string{"write ${workspace}/**"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q\n%s", got, want, dr.Review())
	}
}
