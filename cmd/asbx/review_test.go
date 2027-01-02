package main

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// Found by an adversarial review of the policy core.
// These use real symlinks and the real canon.

type sandbox struct {
	t    *testing.T
	dirs policy.Dirs
}

func newSandbox(t *testing.T) sandbox {
	root := canon(t.TempDir())
	s := sandbox{t, policy.Dirs{Home: root + "/home", RealHome: root + "/home", Workspace: root + "/ws", Tmp: root + "/tmp"}}
	for _, d := range []string{s.dirs.Home, s.dirs.Workspace, s.dirs.Tmp} {
		s.must(os.MkdirAll(d, 0o755))
	}
	return s
}

func (s sandbox) must(err error) {
	s.t.Helper()
	if err != nil {
		s.t.Fatal(err)
	}
}

func (s sandbox) write(path, text string) string {
	s.t.Helper()
	s.must(os.MkdirAll(filepath.Dir(path), 0o755))
	s.must(os.WriteFile(path, []byte(text), 0o644))
	return path
}

func (s sandbox) load(file string) *policy.Policy {
	s.t.Helper()
	doc, err := loadDocument(file)
	s.must(err)
	p, err := resolve(doc, s.dirs)
	s.must(err)
	return p
}

func allows(p *policy.Policy, kind event.Kind, op, target string) bool {
	return policy.Decide(p, event.Event{Kind: kind, RawOp: op, Target: target}).Allow
}

const writeAll = "version: 0\nextends: [base]\nfilesystem: {write: ['${workspace}/**', '~/**']}\n"

// §5.1 rule 10. The next run opens the policy by the name on its command line,
// so whoever can replace the symlink chooses the next policy.
func TestReviewSymlinkToPolicyFileIsProtected(t *testing.T) {
	s := newSandbox(t)
	s.write(s.dirs.Home+"/policies/main.yaml", writeAll)
	link := s.dirs.Workspace + "/policy.yaml"
	s.must(os.Symlink(s.dirs.Home+"/policies/main.yaml", link))
	s.must(os.Symlink(s.dirs.Home+"/policies", s.dirs.Workspace+"/policies"))

	if allows(s.load(link), event.FSWrite, "file-write-unlink", link) {
		t.Error("--policy policy.yaml: the agent may replace that symlink with its own policy")
	}
	if allows(s.load(s.dirs.Workspace+"/policies/main.yaml"), event.FSWrite, "file-write-unlink", s.dirs.Workspace+"/policies") {
		t.Error("--policy policies/main.yaml: the agent may replace the symlinked directory")
	}
}

// Only the first link and the final target are guarded. Replacing a link in
// between, or a symlinked parent, changes what the denied name leads to.
func TestReviewEverySymlinkOnTheWayToAFloorPathIsGuarded(t *testing.T) {
	s := newSandbox(t)
	home := s.dirs.Home
	// .zshrc -> dotfiles/zshrc -> repo/zshrc
	s.write(home+"/repo/zshrc", "")
	s.must(os.Mkdir(home+"/dotfiles", 0o755))
	s.must(os.Symlink(home+"/repo/zshrc", home+"/dotfiles/zshrc"))
	s.must(os.Symlink(home+"/dotfiles/zshrc", home+"/.zshrc"))
	// .config -> dotfiles/config
	s.write(home+"/dotfiles/config/fish/config.fish", "")
	s.must(os.Symlink(home+"/dotfiles/config", home+"/.config"))

	p := s.load(s.write(t.TempDir()+"/p.yaml", writeAll))
	if allows(p, event.FSWrite, "file-write-unlink", home+"/dotfiles/zshrc") &&
		allows(p, event.FSWrite, "file-write-create", home+"/dotfiles/zshrc") {
		t.Error("~/.zshrc -> dotfiles/zshrc -> repo/zshrc: the middle link can be replaced by a planted file")
	}
	if allows(p, event.FSWrite, "file-write-unlink", home+"/.config") &&
		allows(p, event.FSWrite, "file-write-create", home+"/.config/fish/config.fish") {
		t.Error("~/.config -> dotfiles/config: the link can be replaced by a directory with a planted config.fish")
	}
}

// Measured: creating a file through a dangling link is reported, and matched,
// at the link's target. canon stops at the link instead.
func TestReviewDanglingSymlinkIsResolved(t *testing.T) {
	s := newSandbox(t)
	home := s.dirs.Home
	s.must(os.Mkdir(home+"/dotfiles", 0o755))
	s.must(os.Symlink(home+"/dotfiles/zshrc", home+"/.zshrc"))
	p := s.load(s.write(t.TempDir()+"/p.yaml", writeAll))
	if allows(p, event.FSWrite, "file-write-create", home+"/dotfiles/zshrc") {
		t.Error("~/.zshrc points at dotfiles/zshrc, which does not exist yet; the agent may create it")
	}
}

// A known gap (docs/policy-reference.md). The floor entry /**/.env matches a
// name, but the kernel reports resolved paths, so a .env that is a symlink is
// never seen under that name. A run looks for such links when it starts, but only
// in the workspace and one level below.
func TestKnownGapSymlinkedEnvFileIsReadable(t *testing.T) {
	s := newSandbox(t)
	ws := s.dirs.Workspace
	s.write(ws+"/shared/dev-secrets", "TOKEN=x")
	s.must(os.MkdirAll(ws+"/apps/web", 0o755))
	s.must(os.Symlink("../../shared/dev-secrets", ws+"/apps/web/.env"))
	p := s.load(s.write(t.TempDir()+"/p.yaml", writeAll))
	s.must(guard(p, t.TempDir()))
	if !allows(p, event.FSRead, "file-read-data", canon(ws+"/apps/web/.env")) {
		t.Error("the gap is closed; update the documentation")
	}
}

// Measured: the kernel reports and matches /System/Volumes/Data/X as /X.
func TestReviewDataVolumeSpellingIsResolved(t *testing.T) {
	const data = "/System/Volumes/Data"
	if _, err := os.Stat(data); err != nil || runtime.GOOS != "darwin" {
		t.Skip("needs the macOS data volume")
	}
	s := newSandbox(t)
	key := s.write(s.dirs.Workspace+"/key", "")
	p := s.load(s.write(t.TempDir()+"/p.yaml",
		"version: 0\nextends: [base]\nfilesystem: {write: ['${workspace}/**'], deny: ['"+data+key+"']}\n"))
	if allows(p, event.FSRead, "file-read-data", key) {
		t.Errorf("deny %s has no effect on %s, the same file", data+key, key)
	}

	other := s.write(s.dirs.Home+"/notes", "")
	file := s.write(t.TempDir()+"/base.yaml", "version: 0\nextends: [base]\n")
	t.Setenv("TMPDIR", s.dirs.Tmp) // the default one contains this test's files
	if err := policyExplain([]string{"--policy", file, "--workspace", s.dirs.Workspace, "fs.read", data + other}); err == nil {
		t.Errorf("explain says base allows reading %s, which a run denies", data+other)
	}
}

// Rules for sockets are resolved, so the target must be too.
func TestReviewExplainResolvesSocketPaths(t *testing.T) {
	s := newSandbox(t)
	s.must(os.Symlink(s.dirs.Tmp, s.dirs.Workspace+"/run"))
	sock := "unix:" + s.dirs.Workspace + "/run/x.sock"
	file := s.write(t.TempDir()+"/p.yaml", "version: 0\nextends: [base]\nnetwork: {allow: ['"+sock+"']}\n")
	if err := policyExplain([]string{"--policy", file, "--workspace", s.dirs.Workspace, "net.connect", sock}); err != nil {
		t.Errorf("explain denies the very socket the policy lists: %v", err)
	}
}

// A clean result from a trace with missing events is not a clean result.
func TestReviewCheckSaysWhenATraceIsIncomplete(t *testing.T) {
	s := newSandbox(t)
	trace := filepath.Join(t.TempDir(), "t.jsonl")
	d := s.dirs
	s.must((&event.Trace{Header: event.Header{Home: d.Home, RealHome: d.RealHome, Workspace: d.Workspace, Tmp: d.Tmp,
		Incomplete: "log stream died"}}).WriteFile(trace))
	file := s.write(t.TempDir()+"/p.yaml", writeAll)

	r, w, err := os.Pipe()
	s.must(err)
	old := os.Stdout
	os.Stdout = w
	err = policyCheck([]string{"--policy", file, trace})
	os.Stdout = old
	w.Close()
	out, _ := io.ReadAll(r)
	if err == nil && !strings.Contains(string(out), "log stream died") {
		t.Errorf("exit 0 and no warning; output was %q", out)
	}
}

// explain reads ~ and ${realhome} as asbx log writes them, and answers with
// the homes short, so that its answer can be pasted without the account's
// name.
func TestExplainWritesHomesShort(t *testing.T) {
	s := newSandbox(t)
	t.Setenv("HOME", s.dirs.Home) // ~ is then another home than the account's
	t.Setenv("TMPDIR", s.dirs.Tmp)
	real, err := accountHome()
	s.must(err)
	file := s.write(s.dirs.Home+"/policies/p.yaml", "version: 0\nextends: [base]\nfilesystem: {read: ['${realhome}/notes/**'], write: ['~/**']}\n")
	for _, c := range []struct {
		target string
		code   int
		want   []string
	}{
		{"${realhome}/notes/a.txt", 0, []string{"allow  fs.read ${realhome}/notes/a.txt\n", "  allow rule: filesystem.read ${realhome}/notes/**\n", "  written at ~/policies/p.yaml:3:21\n"}},
		{real + "/notes/a.txt", 0, []string{"allow  fs.read ${realhome}/notes/a.txt\n"}},
		{"~/x", 0, []string{"allow  fs.read ~/x\n", "  allow rule: filesystem.write ~/**\n"}},
		{real + "/.ssh/id_ed25519", 1, []string{"deny  fs.read ${realhome}/.ssh/id_ed25519\n", "  built-in sensitive list: ~/.ssh/**."}},
	} {
		out, code := output(t, policyExplain, "--policy", file, "--workspace", s.dirs.Workspace, "fs.read", c.target)
		for _, want := range c.want {
			if code != c.code || !strings.Contains(out, want) {
				t.Errorf("%s: exit %d, want %d and %q in\n%s", c.target, code, c.code, want, out)
			}
		}
		if strings.Contains(out, real) || strings.Contains(out, s.dirs.Home) {
			t.Errorf("%s: a home is written out:\n%s", c.target, out)
		}
	}
}
