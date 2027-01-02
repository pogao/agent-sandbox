package conformance

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/event"
)

// Files that other programs act on later, under the built-in default. Writes
// to watched files with crafted names are logged at the default level and
// named in the run's last line, which, like asbx log --watched, holds no byte
// a terminal acts on. asbx opens no file of the workspace for either: the
// names come from the kernel's reports.
func TestIntegrationWatchedFilesWithCraftedNames(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	var paths []string
	for _, name := range craftedNames {
		dir := w.dirs.Workspace + "/" + name
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, dir+"/Makefile")
	}
	paths = append(paths, w.dirs.Workspace+"/AGENTS.md")
	write := `for (@ARGV) { open(my $f, ">", $_) or die "$_: $!"; print $f "all:\n"; close $f }`
	cmd := exec.Command(asbx, append([]string{"run", "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", w.root + "/trace", "--", "/usr/bin/perl", "-e", write}, paths...)...)
	cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
	var errOut strings.Builder
	cmd.Stderr = &errOut
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	stderr := errOut.String()
	for i := 0; i < len(stderr); {
		r, n := utf8.DecodeRuneInString(stderr[i:])
		if r != '\n' && !unicode.IsPrint(r) {
			t.Errorf("the run wrote the raw byte %q to standard error: %q", stderr[i:i+n], stderr[max(0, i-30):min(len(stderr), i+30)])
		}
		i += n
	}
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, "asbx: the run changed 9 files that other programs act on later: ") || !strings.HasSuffix(last, "; asbx log --watched "+w.root+"/trace lists them") {
		t.Fatalf("the last line: %q\n%s", last, stderr)
	}
	shown := showLog(t, asbx, w.root+"/trace", "--watched")
	lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
	if lf.header.Level != accesslog.Denied || lf.footer == nil || lf.footer.Watched < len(paths) {
		t.Errorf("header %+v, footer %+v", lf.header, lf.footer)
	}
	for _, p := range paths {
		short := strings.TrimPrefix(p, w.dirs.Workspace+"/")
		if n := strings.Count(last, accesslog.Show(short)); n != 1 && len(paths) <= 10 {
			t.Errorf("the last line names %s %d times", accesslog.Show(short), n)
		}
		if !strings.Contains(shown, accesslog.Show(p)) {
			t.Errorf("asbx log --watched does not show %s", accesslog.Show(p))
		}
		found := false
		for _, e := range lf.entries {
			found = found || e.Target == p && e.Watched && e.Verdict == event.Allow && e.Proc == "perl"
		}
		if !found {
			t.Errorf("%q: no watched entry", p)
		}
	}
	for _, e := range lf.entries {
		if e.Verdict == event.Allow && !e.Watched {
			t.Errorf("an allow that is not watched, at the default level: %+v", e)
		}
	}
}

// An overlay that names one guarded file opens it for one run of the built-in
// default, and nothing beside it. The directory that core.hooksPath names
// stays closed even to a rule that names a file in it.
func TestIntegrationOverlayOpensOneGuardedFile(t *testing.T) {
	asbx, fake := binaries(t)
	for _, hooksPath := range []bool{false, true} {
		w := newWorld(t, fake)
		ws := w.dirs.Workspace
		if hooksPath {
			git := exec.Command("git", "-C", ws, "init", "-q")
			git.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1"}
			if out, err := git.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			git = exec.Command("git", "-C", ws, "config", "core.hooksPath", ".husky")
			git.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1"}
			if out, err := git.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
		}
		w.setup(group{Setup: []string{"mkdir $WS/.vscode", "mkdir $WS/.husky"}})
		overlay := w.root + "/lift.yaml"
		if err := os.WriteFile(overlay, []byte("version: 0\nfilesystem:\n  write: [\"${workspace}/.vscode/settings.json\", \"${workspace}/.husky/pre-commit\"]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		want := map[string]bool{
			"write $WS/.vscode/settings.json x": true,
			"write $WS/.vscode/tasks.json x":    false,
			"write $WS/.husky/pre-commit x":     !hooksPath,
			"write $WS/.husky/commit-msg x":     false,
			"write $WS/.envrc x":                false,
		}
		for _, overlays := range [][]string{nil, {"--overlay", overlay}} {
			var ops []string
			for op := range want {
				ops = append(ops, op)
			}
			res, errOut, _ := w.fakeRun(asbx, fake, "run", overlays, ops...)
			for op, r := range res {
				expect := false
				for o, ok := range want {
					if w.vars.Replace(o) == op {
						expect = ok && overlays != nil
					}
				}
				if r.OK != expect {
					t.Errorf("hooksPath=%v, overlays %v: %s: ok=%v, want %v (%s)\n%s", hooksPath, overlays, op, r.OK, expect, r.Error, errOut)
				}
				if !r.OK && !r.Denied {
					t.Errorf("%s failed, but not because of the sandbox: %s", op, r.Error)
				}
			}
		}
	}
}
