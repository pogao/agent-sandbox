package policy

import (
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
	"github.com/pogao/agent-sandbox/presets"
)

// The patterns of the default's files that act later match at the top of the
// workspace as well as below it, for the kernel's filters as for Decide.
func TestRunLaterPatternsMatchAtEveryDepth(t *testing.T) {
	ws := testDirs.Workspace
	for _, c := range []struct{ pattern, top, deeper string }{
		{"/**/.vscode/**", "/.vscode/tasks.json", "/a/b/.vscode/tasks.json"},
		{"/**/.vscode/**", "/.vscode", "/a/.vscode"},
		{"/**/*.code-workspace", "/x.code-workspace", "/a/x.code-workspace"},
		{"/**/.envrc", "/.envrc", "/a/b/c/.envrc"},
		{"/**/Makefile", "/Makefile", "/a/Makefile"},
		{"/**/.github/workflows/**", "/.github/workflows/ci.yml", "/a/.github/workflows/ci.yml"},
		{"/**/HEAD", "/HEAD", "/docs/HEAD"},
	} {
		pat, err := glob.Under(ws, c.pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{ws + c.top, ws + c.deeper} {
			if !pat.Match(path) {
				t.Errorf("%s does not match %s", pat, path)
			}
			filters := 0
			for _, f := range pat.Filters() {
				if f.Kind == glob.Regex && regexMatches(f.Text, path) {
					filters++
				}
			}
			if filters == 0 {
				t.Errorf("no filter of %s matches %s: %v", pat, path, pat.Filters())
			}
		}
		if pat.Match(ws) || pat.Match(ws+"/other") {
			t.Errorf("%s matches too much", pat)
		}
	}
}

// regexMatches reads the small language of glob's expressions: escaped
// literals, [^/], [^/]*, .*, ^ and $.
func regexMatches(expr, s string) bool {
	expr = strings.TrimSuffix(strings.TrimPrefix(expr, "^"), "$")
	var match func(e, s string) bool
	match = func(e, s string) bool {
		switch {
		case e == "":
			return s == ""
		case strings.HasPrefix(e, ".*"):
			for i := 0; i <= len(s); i++ {
				if match(e[2:], s[i:]) {
					return true
				}
			}
			return false
		case strings.HasPrefix(e, "[^/]*"):
			for i := 0; i <= len(s); i++ {
				if match(e[5:], s[i:]) {
					return true
				}
				if i < len(s) && s[i] == '/' {
					return false
				}
			}
			return false
		case strings.HasPrefix(e, "[^/]"):
			return s != "" && s[0] != '/' && match(e[4:], s[1:])
		case strings.HasPrefix(e, `\`):
			return s != "" && s[0] == e[1] && match(e[2:], s[1:])
		}
		return s != "" && s[0] == e[0] && match(e[1:], s[1:])
	}
	return match(expr, s)
}

func defaultPolicy(t *testing.T, overlays ...string) *Policy {
	t.Helper()
	var files []string
	for _, o := range overlays {
		files = append(files, write(t, "overlay.yaml", o))
	}
	doc, err := Loader{Presets: presets.FS}.LoadBuiltin([]string{"default"}, files...)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Resolver{Dirs: runDirs}.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// runDirs are those of a run under the built-in default, with a throwaway home
// and a workspace outside the real one.
var runDirs = Dirs{Home: "/private/tmp/asbx-home-1", RealHome: "/Users/dev", Workspace: "/opt/work/proj", Tmp: "/private/tmp/run"}

func writeTo(p string) event.Event {
	return event.Event{Kind: event.FSWrite, RawOp: "file-write-data", Target: runDirs.Workspace + p}
}

// The default refuses writes to files that act on their own and opens one
// only to a rule that names it exactly; it watches the others.
func TestDefaultGuardsAndWatchesRunLaterFiles(t *testing.T) {
	p := defaultPolicy(t)
	ws := runDirs.Workspace
	for _, f := range []string{"/.vscode/tasks.json", "/a/.idea/x.xml", "/x.code-workspace", "/.envrc", "/a/.envrc", "/.husky/pre-commit",
		"/.pre-commit-config.yaml", "/.devcontainer/devcontainer.json", "/a/.devcontainer.json"} {
		d := Decide(p, writeTo(f))
		if d.Allow || d.Reason != ByDeny || !strings.HasPrefix(d.Rule, "filesystem.guard_write ") || !strings.Contains(d.Note, "${workspace}"+f) {
			t.Errorf("%s: %+v", f, d)
		}
		if d := Decide(p, event.Event{Kind: event.FSRead, Target: ws + f}); !d.Allow {
			t.Errorf("%s cannot be read: %+v", f, d)
		}
	}
	for _, f := range []string{"/Makefile", "/a/package.json", "/AGENTS.md", "/a/b/CLAUDE.md", "/.github/workflows/ci.yml", "/docs/HEAD"} {
		if d := Decide(p, writeTo(f)); !d.Allow || !d.Watched {
			t.Errorf("%s: %+v", f, d)
		}
		if d := Decide(p, event.Event{Kind: event.FSRead, Target: ws + f}); !d.Allow || d.Watched {
			t.Errorf("reading %s: %+v", f, d)
		}
	}
	for _, f := range []string{"/.git/HEAD", "/.git/logs/HEAD", "/node_modules/x/package.json", "/a/node_modules/Makefile", "/notes.md"} {
		if d := Decide(p, writeTo(f)); !d.Allow || d.Watched {
			t.Errorf("%s: %+v", f, d)
		}
	}
	// A refused write is not watched: it changed nothing.
	if d := Decide(p, event.Event{Kind: event.FSWrite, Target: "/private/etc/Makefile"}); d.Allow || d.Watched {
		t.Errorf("outside: %+v", d)
	}
}

func TestAnOverlayOpensOneGuardedFile(t *testing.T) {
	p := defaultPolicy(t, "version: 0\nfilesystem:\n  write: [\"${workspace}/.vscode/settings.json\", \"${workspace}/.idea/**\"]\n")
	for f, allow := range map[string]bool{
		"/.vscode/settings.json":   true,
		"/.vscode/tasks.json":      false,
		"/a/.vscode/settings.json": false,
		"/.idea/workspace.xml":     false, // a wildcard does not name it
	} {
		if d := Decide(p, writeTo(f)); d.Allow != allow {
			t.Errorf("%s: %+v, want allow=%v", f, d, allow)
		}
	}
	// The way to the file is open too, and nothing beside it.
	if d := Decide(p, event.Event{Kind: event.FSWrite, RawOp: event.OpCreate, Target: runDirs.Workspace + "/.vscode"}); !d.Allow {
		t.Errorf("the directory: %+v", d)
	}
}

// A deny and the sensitive list still beat a rule that names a guarded file.
func TestGuardWriteYieldsToNoDeny(t *testing.T) {
	p := load(t, `version: 0
extends: [base]
filesystem:
  write: ["${workspace}/**", "${workspace}/.envrc", "${workspace}/.git/hooks/.envrc"]
  deny_write: ["${workspace}/.envrc"]
  guard_write: ["${workspace}/**/.envrc"]
`)
	for f, reason := range map[string]Reason{"/.envrc": ByDeny, "/.git/hooks/.envrc": ByFloor} {
		if d := Decide(p, event.Event{Kind: event.FSWrite, Target: testDirs.Workspace + f}); d.Allow || d.Reason != reason {
			t.Errorf("%s: %+v", f, d)
		}
	}
}
