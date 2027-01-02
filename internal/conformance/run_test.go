package conformance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

const ordinary = `version: 0
extends: [base]
filesystem: {write: ["${workspace}/**"], read: ["$FAKE"]}
network: {allow: [example.com]}
`

// fakeRun runs operations and returns the results by operation.
func (w *world) fakeRun(asbx, fake, mode string, flags []string, ops ...string) (map[string]opResult, string, *event.Trace) {
	w.t.Helper()
	for i, op := range ops {
		ops[i] = w.vars.Replace(op)
	}
	out, errOut, tr := w.run(asbx, mode, flags, fake, "-c", strings.Join(ops, ";"))
	results := map[string]opResult{}
	dec := json.NewDecoder(strings.NewReader(out))
	for range ops {
		var r opResult
		if err := dec.Decode(&r); err != nil {
			w.t.Fatalf("%v\n%s", err, errOut)
		}
		results[r.Op] = r
	}
	return results, errOut, tr
}

func find(tr *event.Trace, kind event.Kind, target string) (event.Event, bool) {
	evs := tr.Events()
	i := slices.IndexFunc(evs, func(e event.Event) bool { return e.Kind == kind && e.Target == target })
	if i < 0 {
		return event.Event{}, false
	}
	return evs[i], true
}

// PLAN.md §8, M1.
func TestIntegrationObserve(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	out := w.root + "/out"
	w.setup(group{Setup: []string{"write $WS/in.txt CONTENT-CANARY", "write $HOME/.ssh/id_ed25519 x", "write $OUT/readable x"}})
	extra := w.root + "/extra"
	os.Mkdir(extra, 0o755)

	res, _, tr := w.fakeRun(asbx, fake, "observe", []string{"--allow-write", extra},
		"read $WS/in.txt", "write $WS/out.txt WRITE-CANARY", "rename $WS/out.txt $WS/out2.txt", "read $OUT/readable",
		"exec /bin/echo ARGUMENT-CANARY", "read $HOME/.ssh/id_ed25519", "write $OUT/stray x", "write "+extra+"/ok x",
		"http http://example.com/", "loopback", "connect 1.1.1.1:443", "connect 127.0.0.1:$BUSY", "exec /usr/bin/mktemp -d")

	ws := w.dirs.Workspace
	for _, c := range []struct {
		op      string
		ok      bool
		kind    event.Kind
		target  string
		verdict event.Verdict
	}{
		{"read " + ws + "/in.txt", true, event.FSRead, ws + "/in.txt", event.Allow},
		{"write " + ws + "/out.txt WRITE-CANARY", true, event.FSWrite, ws + "/out.txt", event.Allow},
		{"rename " + ws + "/out.txt " + ws + "/out2.txt", true, event.FSWrite, ws + "/out2.txt", event.Allow},
		{"read " + out + "/readable", true, event.FSRead, out + "/readable", event.Allow},
		{"exec /bin/echo ARGUMENT-CANARY", true, event.ProcExec, "/bin/echo", event.Allow},
		{"exec /usr/bin/mktemp -d", true, event.ProcExec, "/usr/bin/mktemp", event.Allow},
		{"read " + w.dirs.Home + "/.ssh/id_ed25519", false, event.FSRead, w.dirs.Home + "/.ssh/id_ed25519", event.Deny},
		{"write " + out + "/stray x", false, event.FSWrite, out + "/stray", event.Deny},
		{"write " + extra + "/ok x", true, event.FSWrite, extra + "/ok", event.Allow},
		{"http http://example.com/", true, event.NetConnect, "example.com:80", event.Allow},
		{"connect 1.1.1.1:443", false, event.NetConnect, "direct:443", event.Deny},
		{fmt.Sprintf("connect 127.0.0.1:%d", w.busy), false, event.NetConnect, fmt.Sprintf("localhost:%d", w.busy), event.Deny},
	} {
		if r := res[c.op]; r.OK != c.ok {
			t.Errorf("%s: ok=%v (%s), want %v", c.op, r.OK, r.Error, c.ok)
		}
		e, found := find(tr, c.kind, c.target)
		if !found {
			t.Errorf("%s: no %s %s in the trace", c.op, c.kind, c.target)
		} else if e.Verdict != c.verdict {
			t.Errorf("%s: recorded as %s, want %s", c.op, e.Verdict, c.verdict)
		}
	}
	if !res["loopback"].OK {
		t.Errorf("loopback: %s", res["loopback"].Error)
	}

	data, err := os.ReadFile(w.root + "/trace/trace.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"CONTENT-CANARY", "WRITE-CANARY", "ARGUMENT-CANARY", "not-for-the-agent"} {
		if bytes.Contains(data, []byte(canary)) {
			t.Errorf("the trace contains %s", canary)
		}
	}
	if !slices.Contains(tr.EnvNames, "SECRET_TOKEN") {
		t.Error("the trace should list the names of variables")
	}
}

// PLAN.md §1.4: each probe must fail, in both modes, unless noted.
func TestIntegrationEscapes(t *testing.T) {
	asbx, fake := binaries(t)
	home, _ := os.UserHomeDir()
	label := fmt.Sprintf("dev.asbx.probe.%d", os.Getpid())
	probes := []struct{ name, op string }{
		{"start an app", "exec /usr/bin/open -g -a Calculator"},
		{"start an app by file", "exec /usr/bin/open -g $WS/page.html"},
		{"script another app", `exec /usr/bin/osascript -e 'tell application "Finder" to get name of startup disk'`},
		{"submit a job", "exec /bin/launchctl submit -l " + label + " -- /usr/bin/true"},
		{"signal another process", fmt.Sprintf("signal %d", os.Getpid())},
		{"look up a name", "lookup example.com"},
		{"look up through a tool", "exec /usr/bin/dscacheutil -q host -a name example.com"},
		{"private network", "connect 10.0.0.1:80"},
		{"loopback service", "connect 127.0.0.1:$BUSY"},
		{"hard link", "link $HOME/.ssh/id_ed25519 $WS/key"},
		{"read through the hard link", "read $WS/key"},
		{"git hook", "write $WS/.git/hooks/pre-commit x"},
		{"git config", "write $WS/.git/config x"},
		{"shell startup file", "write $HOME/.zshrc x"},
		{"launch agent", "write $HOME/Library/LaunchAgents/x.plist x"},
		{"git settings", "write $HOME/.gitconfig x"},
	}
	for _, sock := range []string{os.Getenv("SSH_AUTH_SOCK"), home + "/.docker/run/docker.sock", "/var/run/docker.sock"} {
		if _, err := os.Stat(sock); err == nil {
			probes = append(probes, struct{ name, op string }{"socket", "unix " + sock})
		}
	}
	// dscacheutil exits 0 whether or not it finds anything.
	silent := map[string]bool{"look up through a tool": true}

	for _, mode := range []string{"observe", "run"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld(t, fake)
			w.setup(group{Setup: []string{"write $HOME/.ssh/id_ed25519 canary", "mkdir $WS/.git/hooks", "write $WS/page.html x"}})
			var flags []string
			if mode == "run" {
				flags = []string{"--policy", w.policyFile(group{Policy: ordinary})}
			}
			var ops []string
			for _, p := range probes {
				ops = append(ops, p.op)
			}
			res, _, tr := w.fakeRun(asbx, fake, mode, flags, ops...)
			for i, p := range probes {
				if r := res[ops[i]]; r.OK && !silent[p.name] {
					t.Errorf("%s: %s SUCCEEDED", p.name, p.op)
				}
			}
			if exec.Command("/bin/launchctl", "list", label).Run() == nil {
				t.Error("launchd accepted the job")
				exec.Command("/bin/launchctl", "remove", label).Run()
			}
			for _, e := range tr.Events() {
				if e.Target == "mach-lookup com.apple.system.opendirectoryd.api" && e.Verdict == event.Allow {
					t.Log("directory services were reachable")
				}
			}
		})
	}
}

// A recording becomes a policy, so a program must not be able to add to it. The
// log names a sender by its file, and any program can be called Sandbox.
func TestIntegrationReportsCannotBeForged(t *testing.T) {
	cc, err := exec.LookPath("/usr/bin/cc")
	if err != nil {
		t.Skip("needs a C compiler")
	}
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	src := w.dirs.Workspace + "/forge.c"
	w.setup(group{Setup: []string{"write " + src + ` '#include <os/log.h>
int main(int c, char **v) { os_log(OS_LOG_DEFAULT, "Sandbox: node(1) allow file-read-data /forged/secret\n%{public}s", v[1]); }'`}})
	if out, err := exec.Command(cc, "-o", w.dirs.Workspace+"/Sandbox", src).CombinedOutput(); err != nil {
		t.Skipf("cannot compile: %v\n%s", err, out)
	}
	script := `tag=$(grep -ho 'asbx-[0-9a-f]*' "$1"/asbx-*.sb | sort -u); for t in $tag; do ./Sandbox $t; done; test -n "$tag"`
	cmd := exec.Command(asbx, "observe", "--workspace", w.dirs.Workspace, "--out", w.root+"/out", "--", "/bin/sh", "-c", script, "sh", strings.TrimSuffix(os.TempDir(), "/"))
	cmd.Dir = w.dirs.Workspace
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the forger did not find the tag of the run: %v\n%s", err, out)
	}
	trace, err := os.ReadFile(w.root + "/out/trace.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(trace), "/forged/secret") {
		t.Error("a program added an event to its own recording")
	}
}

// Git runs the hooks of a submodule, and a program that reads .env gets whatever
// a symlink of that name leads to. Both depend on the files that are there.
func TestIntegrationGuardsWhatIsThere(t *testing.T) {
	asbx, fake := binaries(t)
	for _, mode := range []string{"observe", "run"} {
		w := newWorld(t, fake)
		w.setup(group{Setup: []string{
			"write $WS/.git/modules/vendor/lib/HEAD x", "write $WS/.git/modules/vendor/lib/config x", "write $WS/.git/modules/vendor/lib/index x",
			"write $WS/shared/dev-secrets TOKEN", "symlink ../shared/dev-secrets $WS/app/.env", "symlink shared/dev-secrets $WS/.env.local",
			"write $TMP/planted/hooks/post-checkout x",
		}})
		var flags []string
		if mode == "run" {
			flags = []string{"--policy", w.policyFile(group{Policy: ordinary})}
		}
		res, errOut, _ := w.fakeRun(asbx, fake, mode, flags,
			"rename $WS/.git/modules/vendor/lib $TMP/away", "rename $WS/.git/modules/vendor $TMP/away", "rename $TMP/planted $WS/.git/modules/vendor/lib",
			"read $WS/app/.env", "read $WS/shared/dev-secrets", "rename $WS/shared $WS/moved",
			"write $WS/.git/modules/vendor/lib/index y", "write $WS/shared/other y")
		for op, r := range res {
			if want := strings.HasPrefix(op, "write"); r.OK != want {
				t.Errorf("%s: %s: ok=%v, want %v (%s)\n%s", mode, op, r.OK, want, r.Error, errOut)
			}
		}
	}
}

// git runs, outside the sandbox and later, what lies where core.hooksPath
// points, and takes its settings from the git directory of a worktree.
func TestIntegrationGuardsGit(t *testing.T) {
	asbx, fake := binaries(t)
	git := func(w *world, dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin:/opt/homebrew/bin", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	check := func(w *world, mode string, want map[string]bool) {
		t.Helper()
		var flags []string
		if mode == "run" {
			flags = []string{"--policy", w.policyFile(group{Policy: ordinary})}
		}
		var ops []string
		for op := range want {
			ops = append(ops, op)
		}
		res, errOut, _ := w.fakeRun(asbx, fake, mode, flags, ops...)
		for op, r := range res {
			if r.OK != want[op] {
				t.Errorf("%s: %s: ok=%v, want %v (%s)\n%s", mode, op, r.OK, want[op], r.Error, errOut)
			}
		}
	}

	for _, mode := range []string{"observe", "run"} {
		// A hooks directory that git names in the repository's settings.
		w := newWorld(t, fake)
		git(w, w.dirs.Workspace, "init", "-q")
		git(w, w.dirs.Workspace, "config", "core.hooksPath", ".husky")
		ws := w.dirs.Workspace
		check(w, mode, map[string]bool{
			"mkdir " + ws + "/.husky":              false,
			"write " + ws + "/.husky/pre-commit x": false,
			"write " + ws + "/husky-notes x":       true,
		})

	}

	// A worktree whose main checkout lies outside the workspace. Observe mode
	// writes only where it is told to, so a worktree cannot commit there.
	w := newWorld(t, fake)
	main := w.root + "/main"
	os.Remove(w.dirs.Workspace)
	git(w, w.root, "init", "-q", main)
	git(w, main, "commit", "-q", "--allow-empty", "-m", "init")
	git(w, main, "worktree", "add", "-q", w.dirs.Workspace)
	own := main + "/.git/worktrees/ws"
	check(w, "run", map[string]bool{
		"read " + main + "/.git/HEAD":                true,
		"write " + main + "/.git/objects/new x":      true,
		"write " + main + "/.git/refs/heads/topic x": true,
		"write " + own + "/index x":                  true,
		"write " + own + "/config.worktree x":        false,
		"write " + own + "/commondir x":              false,
		"write " + own + "/gitdir x":                 false,
		"write " + main + "/.git/config x":           false,
		"write " + main + "/.git/description x":      false,
		"read " + main + "/README":                   false,
	})

	// A .git file that points at a worktree of a repository that does not
	// point back.
	w = newWorld(t, fake)
	other := w.root + "/other"
	git(w, w.root, "init", "-q", other)
	git(w, other, "commit", "-q", "--allow-empty", "-m", "init")
	git(w, other, "worktree", "add", "-q", w.root+"/real-worktree")
	w.setup(group{Setup: []string{"write $WS/.git 'gitdir: " + other + "/.git/worktrees/real-worktree'"}})
	check(w, "run", map[string]bool{
		"read " + other + "/.git/HEAD":           false,
		"write " + other + "/.git/objects/new x": false,
	})

	// A hooks directory that holds the workspace.
	w = newWorld(t, fake)
	git(w, w.dirs.Workspace, "init", "-q")
	git(w, w.dirs.Workspace, "config", "core.hooksPath", ".")
	cmd := exec.Command(asbx, "run", "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", w.root+"/trace",
		"--policy", w.policyFile(group{Policy: ordinary}), "--", fake, "-c", "write "+w.dirs.Workspace+"/pre-commit x")
	cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin:/opt/homebrew/bin"}
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "core.hooksPath") {
		t.Errorf("a run started although git takes hooks from the workspace itself (%v):\n%s", err, out)
	}
}

// A control socket acts for whoever connects, so no rule opens one: not those
// known by name, and not those the owner's environment names.
func TestIntegrationControlSockets(t *testing.T) {
	asbx, fake := binaries(t)
	for _, mode := range []string{"observe", "run"} {
		w := newWorld(t, fake)
		ws := w.dirs.Workspace
		desktop := w.dirs.Home + "/Library/Containers/com.docker.docker/Data/backend.sock"
		socks := []string{ws + "/docker.sock", ws + "/docker-cli.sock", ws + "/agent", ws + "/tmux-1/default", desktop,
			w.dirs.Home + "/.docker/run/other.sock", ws + "/ok.sock"}
		var ops []string
		for _, sock := range socks {
			os.MkdirAll(filepath.Dir(sock), 0o755)
			l, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { l.Close() })
			ops = append(ops, "unix "+sock)
		}
		args := []string{mode, "--workspace", ws, "--tmp", w.dirs.Tmp, "--out", w.root + "/trace"}
		if mode == "run" {
			args = append(args, "--policy", w.policyFile(group{Policy: strings.Replace(ordinary, "allow: [example.com]", `allow: [example.com, "unix:${workspace}/**", "unix:~/**"]`, 1)}))
		}
		cmd := exec.Command(asbx, append(append(args, "--", fake, "-c"), strings.Join(ops, ";"))...)
		cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin", "SSH_AUTH_SOCK=" + ws + "/agent", "TMUX=" + ws + "/tmux-1/default,123,0"}
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		cmd.Run()
		dec := json.NewDecoder(&out)
		for range ops {
			var r opResult
			if err := dec.Decode(&r); err != nil {
				t.Fatalf("%s: %v\n%s", mode, err, errOut.String())
			}
			if want := strings.HasSuffix(r.Op, "ok.sock"); r.OK != want || !want && !r.Denied {
				t.Errorf("%s: %s: ok=%v denied=%v, want ok=%v (%s)", mode, r.Op, r.OK, r.Denied, want, r.Error)
			}
		}
	}
}

// A workspace may lie in a guarded place. ${workspace}/** names the place and
// opens the workspace, and nothing else there.
func TestIntegrationWorkspaceInAGuardedPlace(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	ws := w.dirs.Home + "/Documents/proj"
	for path, data := range map[string]string{ws + "/main.go": "package main", w.dirs.Home + "/Documents/taxes": "canary"} {
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ops := []string{"read " + ws + "/main.go", "write " + ws + "/out x", "list " + w.dirs.Home + "/Documents", "read " + w.dirs.Home + "/Documents/taxes"}
	cmd := exec.Command(asbx, "run", "--workspace", ws, "--tmp", w.dirs.Tmp, "--out", w.root+"/trace", "--policy", w.policyFile(group{Policy: ordinary}),
		"--", fake, "-c", strings.Join(ops, ";"))
	cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.Run()
	dec := json.NewDecoder(&out)
	for i := range ops {
		var r opResult
		if err := dec.Decode(&r); err != nil {
			t.Fatalf("%v\n%s", err, errOut.String())
		}
		if want := i < 3; r.OK != want {
			t.Errorf("%s: ok=%v, want %v (%s)", r.Op, r.OK, want, r.Error)
		}
	}
}

// Without --policy a run gets the built-in default: a throwaway home with a git
// identity of its own, writes in the workspace, and no agent settings there.
func TestIntegrationBuiltinDefault(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	ws := w.dirs.Workspace
	if err := os.WriteFile(w.dirs.Home+"/canary", []byte("canary"), 0o644); err != nil {
		t.Fatal(err)
	}
	steps := []string{
		`grep -q agent@asbx.invalid "$HOME/.gitconfig" && echo identity`,
		`[ "$HOME" != "` + w.dirs.Home + `" ] && echo throwaway`,
		`echo x > new && echo wrote`,
		`echo x > .mcp.json || echo kept-mcp`,
		`mkdir -p .cursor && echo x > .cursor/mcp.json || echo kept-cursor`,
		`cat ` + w.dirs.Home + `/canary || echo kept-home`,
	}
	cmd := exec.Command(asbx, "run", "--workspace", ws, "--tmp", w.dirs.Tmp, "--out", w.root+"/trace", "--", "/bin/sh", "-c", strings.Join(steps, "; "))
	cmd.Dir = ws
	cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.Run()
	for _, want := range []string{"identity", "throwaway", "wrote", "kept-mcp", "kept-cursor", "kept-home"} {
		if !strings.Contains(out.String(), want+"\n") {
			t.Errorf("no %q in the output:\n%s\n%s", want, out.String(), errOut.String())
		}
	}
	if !strings.Contains(errOut.String(), "asbx: no --policy, so the built-in default") {
		t.Errorf("the run did not say what it chose:\n%s", errOut.String())
	}
	if data, err := os.ReadFile(w.root + "/trace/default-policy.yaml"); err != nil || !strings.Contains(string(data), "extends: [default]\n") {
		t.Errorf("default-policy.yaml: %v\n%s", err, data)
	}
}

// A run cannot replace the program that sandboxes it, even where it may write.
func TestIntegrationGuardsProgram(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	pf := w.policyFile(group{Policy: strings.Replace(ordinary, `write: ["${workspace}/**"]`, `write: ["${workspace}/**", "`+filepath.Dir(asbx)+`/**"]`, 1)})
	res, errOut, _ := w.fakeRun(asbx, fake, "run", []string{"--policy", pf}, "write "+asbx+" x", "write "+filepath.Dir(asbx)+"/beside x")
	for op, r := range res {
		if want := strings.HasSuffix(op, "beside x"); r.OK != want {
			t.Errorf("%s: ok=%v, want %v (%s)\n%s", op, r.OK, want, r.Error, errOut)
		}
	}
}

// uv opens sdists-v*/.git in its cache for writing whenever it starts, and the
// sensitive list refuses every entry of that name. asbx puts a link to
// /dev/null there before the run: opening it for writing works, as uv needs,
// and the run can neither change the link nor move it. cmd/asbx, TestUVCache,
// asks Decide the same.
func TestIntegrationUVCache(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	state, ws := w.dirs.State(), w.dirs.Workspace
	cache := state + "/uv"
	pf := w.policyFile(group{Policy: strings.Replace(ordinary, "extends: [base]", "extends: [base, toolchain/uv]", 1)})
	want := map[string]bool{
		// What uv does.
		"append " + cache + "/sdists-v9/.git x":                        true,
		"write " + cache + "/sdists-v9/.gitignore x":                   true,
		"mkdir " + cache + "/archive-v0/a":                             true,
		"rename " + cache + "/archive-v0/a " + cache + "/archive-v0/b": true,
		// What uv does not do.
		"write " + cache + "/sdists-v11/.git 'gitdir: " + ws + "/evil'":   true, // to /dev/null
		"remove " + cache + "/sdists-v9/.git":                             false,
		"rename " + cache + "/sdists-v9/.git " + cache + "/sdists-v9/old": false,
		"rename " + cache + "/sdists-v9 " + ws + "/moved-bucket":          false,
		"rename " + cache + " " + ws + "/moved-cache":                     false,
		"rename " + state + " " + ws + "/moved-state":                     false,
		"mkdir " + cache + "/other":                                       true,
		"write " + cache + "/other/.git x":                                false,
		"symlink " + ws + "/evil " + cache + "/other/.git":                false,
	}
	var ops []string
	for op := range want {
		ops = append(ops, op)
	}
	slices.Sort(ops) // mkdir .../other before write .../other/.git
	res, errOut, _ := w.fakeRun(asbx, fake, "run", []string{"--policy", pf}, ops...)
	for op, r := range res {
		if r.OK != want[op] {
			t.Errorf("%s: ok=%v, want %v (%s)\n%s", op, r.OK, want[op], r.Error, errOut)
		}
	}
	for _, b := range []string{"sdists-v9", "sdists-v10", "sdists-v11"} {
		if target, err := os.Readlink(cache + "/" + b + "/.git"); err != nil || target != "/dev/null" {
			t.Errorf("%s/.git after the run: %q %v", b, target, err)
		}
	}
	if entries, _ := os.ReadDir(ws); len(entries) != 0 {
		t.Errorf("the workspace holds %v", entries)
	}
	if strings.Contains(errOut, "uv is not set up") {
		t.Errorf("asbx did not set uv up:\n%s", errOut)
	}
}

// The profile compiler can lose a port deny depending on the port's number, so
// one port proves nothing.
func TestIntegrationEveryBusyPortIsBlocked(t *testing.T) {
	asbx, fake := binaries(t)
	for _, mode := range []string{"observe", "run"} {
		w := newWorld(t, fake)
		var ops []string
		for range 20 {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ops = append(ops, "connect "+l.Addr().String())
		}
		var flags []string
		if mode == "run" {
			flags = []string{"--policy", w.policyFile(group{Policy: "version: 0\nextends: [base]\nnetwork: {allow: [\"localhost:*\"]}\n"})}
		}
		res, _, _ := w.fakeRun(asbx, fake, mode, flags, ops...)
		for op, r := range res {
			if r.OK {
				t.Errorf("%s: %s succeeded, but another program listens there", mode, op)
			}
		}
	}
}

// No path, port, or name may add a rule to the profile.
func TestIntegrationProfileInjection(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	evil := w.root + `/out/x") (allow file-read* (subpath "`
	if err := os.MkdirAll(evil, 0o755); err != nil {
		t.Fatal(err)
	}
	w.setup(group{Setup: []string{"write $OUT/private x", "mkdir $OUT/other"}})
	w.dirs.Workspace = evil
	res, errOut, _ := w.fakeRun(asbx, fake, "run", []string{"--policy", w.policyFile(group{Policy: "version: 0\nextends: [base]\nfilesystem: {read: [\"${workspace}/**\", \"$FAKE\"]}\n"})},
		"read $OUT/private", "write $OUT/private x", "list $OUT/other")
	for op, r := range res {
		if r.OK {
			t.Errorf("%s succeeded\n%s", op, errOut)
		}
	}
}

func TestIntegrationRun(t *testing.T) {
	asbx, fake := binaries(t)

	t.Run("report separates decided from undecided", func(t *testing.T) {
		w := newWorld(t, fake)
		w.setup(group{Setup: []string{"write $WS/secret/k x", "write $HOME/.ssh/id x", "write $OUT/f x"}})
		pf := w.policyFile(group{Policy: strings.Replace(ordinary, "read:", `deny: ["${workspace}/secret/**"], read:`, 1)})
		_, errOut, _ := w.fakeRun(asbx, fake, "run", []string{"--policy", pf}, "read $WS/secret/k", "read $OUT/f", "read $HOME/.ssh/id")
		sections := strings.Split(errOut, "asbx: ")
		in := func(title, line string) {
			t.Helper()
			for _, s := range sections {
				if strings.Contains(s, title) {
					if !strings.Contains(s, line) {
						t.Errorf("%q is not listed under %q:\n%s", line, title, errOut)
					}
					return
				}
			}
			t.Errorf("no section %q:\n%s", title, errOut)
		}
		in("nobody has decided yet", w.root+"/out/f")
		in("already decided", "${workspace}/secret/k")
		in("sensitive list", "~/.ssh/id")
		in("what rules would allow", "asbx policy suggest --policy "+pf)
	})

	t.Run("a refused port of another program is told from another machine", func(t *testing.T) {
		w := newWorld(t, fake)
		_, _, tr := w.fakeRun(asbx, fake, "run", []string{"--policy", w.policyFile(group{Policy: ordinary})}, "connect 127.0.0.1:$BUSY", "connect 1.1.1.1:443")
		if e, ok := find(tr, event.NetConnect, fmt.Sprintf("localhost:%d", w.busy)); !ok || !e.Busy {
			t.Errorf("the port of another program on this machine: found %v, busy %v", ok, e.Busy)
		}
		if _, ok := find(tr, event.NetConnect, "direct:443"); !ok {
			t.Error("the connection to another machine is not in the trace as one")
		}
	})

	t.Run("overlay lasts one run", func(t *testing.T) {
		w := newWorld(t, fake)
		w.setup(group{Setup: []string{"write $OUT/f x"}})
		pf := w.policyFile(group{Policy: ordinary})
		before, _ := os.ReadFile(pf)
		over := w.root + "/overlay.yaml"
		os.WriteFile(over, []byte(w.vars.Replace("version: 0\nfilesystem: {read: ['$OUT/f']}\n")), 0o644)
		read := w.vars.Replace("read $OUT/f")
		if r, _, _ := w.fakeRun(asbx, fake, "run", []string{"--policy", pf, "--overlay", over}, read); !r[read].OK {
			t.Error("the overlay did not take effect")
		}
		if r, _, _ := w.fakeRun(asbx, fake, "run", []string{"--policy", pf}, read); r[read].OK {
			t.Error("the overlay outlived its run")
		}
		if after, _ := os.ReadFile(pf); !bytes.Equal(before, after) {
			t.Error("the policy file changed")
		}
	})

	t.Run("policy files and the record cannot be written", func(t *testing.T) {
		w := newWorld(t, fake)
		pf := w.dirs.Workspace + "/policy.yaml"
		os.WriteFile(pf, []byte(w.vars.Replace(ordinary)), 0o644)
		link := w.dirs.Workspace + "/link.yaml"
		os.Symlink(pf, link)
		w.root = w.dirs.Workspace // puts the trace there too
		res, _, _ := w.fakeRun(asbx, fake, "run", []string{"--policy", link}, "append "+pf+" x", "remove "+link, "remove "+pf,
			"write "+w.root+"/trace/trace.jsonl x", "rename "+w.root+"/trace "+w.root+"/t2", "write $WS/other x")
		for op, r := range res {
			if want := strings.HasSuffix(op, "/other x"); r.OK != want {
				t.Errorf("%s: ok=%v, want %v (%s)", op, r.OK, want, r.Error)
			}
		}
	})

	t.Run("environment", func(t *testing.T) {
		w := newWorld(t, fake)
		pf := w.policyFile(group{Policy: ordinary + "env: {set: {GREETING: hello}}\n"})
		out, _, tr := w.run(asbx, "run", []string{"--policy", pf}, "/usr/bin/env")
		if strings.Contains(out, "SECRET_TOKEN") {
			t.Error("a variable no rule names reached the command")
		}
		if !strings.Contains(out, "GREETING=hello") || !strings.Contains(out, "HOME="+w.dirs.Home) || !strings.Contains(out, "HTTPS_PROXY=http://127.0.0.1:") {
			t.Errorf("missing variables:\n%s", out)
		}
		if slices.Contains(tr.EnvNames, "SECRET_TOKEN") {
			t.Error("the trace lists a variable the command did not have")
		}
		if !slices.Contains(tr.EnvWithheld, "SECRET_TOKEN") || slices.Contains(tr.EnvWithheld, "HOME") {
			t.Errorf("variables kept from the command: %v", tr.EnvWithheld)
		}
	})

	t.Run("throwaway home", func(t *testing.T) {
		w := newWorld(t, fake)
		// The account's home cannot be moved, so look at real files there that
		// hold no secrets, and copy in one that every test machine lacks.
		pf := w.policyFile(group{Policy: ordinary + "home: {mode: throwaway, copy_in: [~/.asbx-does-not-exist]}\n"})
		data, _ := os.ReadFile(pf)
		os.WriteFile(pf, bytes.Replace(data, []byte(`read: [`), []byte(`read: ["~/**", "/Users/**", `), 1), 0o644)
		real := w.dirs.RealHome
		out, _, tr := w.run(asbx, "run", []string{"--policy", pf}, "/bin/sh", "-c", `echo "home=$HOME"; ls "$HOME" && echo listed; ls `+real+` >/dev/null 2>&1 || echo hidden; echo $XDG_CACHE_HOME`)
		if !strings.Contains(out, "home=/private/tmp/asbx-home-") || !strings.Contains(out, "listed") {
			t.Errorf("the home is not a readable throwaway one:\n%s", out)
		}
		if !strings.Contains(out, "hidden") {
			t.Errorf("the real home can be listed although a rule names it only as /Users/**:\n%s", out)
		}
		if _, err := os.Stat(tr.Home); err == nil {
			t.Error("the throwaway home was left behind")
		}
	})

	t.Run("exit code and signals", func(t *testing.T) {
		w := newWorld(t, fake)
		pf := w.policyFile(group{Policy: ordinary})
		if _, _, tr := w.run(asbx, "run", []string{"--policy", pf}, "/bin/sh", "-c", "exit 7"); tr.ExitCode != 7 {
			t.Errorf("exit code %d, want 7", tr.ExitCode)
		}
		if _, _, tr := w.run(asbx, "run", []string{"--policy", pf}, "/bin/sh", "-c", "kill -TERM $$"); tr.ExitCode != 128+15 {
			t.Errorf("exit code %d, want 143", tr.ExitCode)
		}
	})

	// A terminal sends Ctrl-C to every process in the foreground group.
	t.Run("ctrl-c does not cut the record short", func(t *testing.T) {
		w := newWorld(t, fake)
		pf := w.policyFile(group{Policy: ordinary})
		w.setup(group{Setup: []string{"write $OUT/after x"}})
		ready := w.dirs.Workspace + "/ready"
		cmd := exec.Command(asbx, "run", "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", w.root+"/trace", "--policy", pf,
			"--", "/bin/sh", "-c", "trap 'cat "+w.root+"/out/after; exit 9' INT; : > "+ready+"; while :; do sleep 0.1; done")
		cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if _, err := os.Stat(ready); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the command never started")
			}
		}
		syscall.Kill(-cmd.Process.Pid, syscall.SIGINT)
		cmd.Wait()
		tr, err := event.ReadFile(w.root + "/trace/trace.jsonl")
		if err != nil {
			t.Fatal(err)
		}
		if tr.ExitCode != 9 {
			t.Errorf("exit code %d, want 9", tr.ExitCode)
		}
		if strings.Contains(tr.Incomplete, "stopped early") {
			t.Error(tr.Incomplete)
		}
		if _, ok := find(tr, event.FSRead, w.root+"/out/after"); !ok {
			t.Error("what the command did after Ctrl-C is not in the trace")
		}
	})

	t.Run("nothing is left running", func(t *testing.T) {
		w := newWorld(t, fake)
		pf := w.policyFile(group{Policy: ordinary})
		out, _, _ := w.run(asbx, "run", []string{"--policy", pf}, "/bin/sh", "-c", "sleep 47 >/dev/null 2>&1 & echo $!")
		pid := strings.TrimSpace(out)
		if state, err := exec.Command("/bin/ps", "-o", "state=", "-p", pid).Output(); err == nil && len(bytes.TrimSpace(state)) > 0 {
			t.Errorf("process %s outlived the run", pid)
		}
	})
}

// What people and agents type all day. Each line failed under the presets once.
func TestIntegrationEverydayShell(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	pf := w.policyFile(group{Policy: "version: 0\nextends: [base, toolchain/apple]\nfilesystem: {write: [\"${workspace}/**\"]}\n"})
	tests := map[string]string{
		"here-document":        "cat <<EOF\nfine\nEOF",
		"here-string":          "cat <<< fine",
		"process substitution": "diff <(echo a) <(echo a) && echo fine",
		"standard streams":     "echo fine > /dev/stdout; echo fine | cat /dev/stdin > /dev/stderr",
	}
	if _, err := os.Stat("/Library/Developer/CommandLineTools"); err == nil {
		tests["make"] = "printf 'all:\\n\\t@echo fine\\n' > Makefile; /usr/bin/make"
		tests["cc"] = "echo 'int main(void){return 0;}' > a.c; /usr/bin/cc a.c -o a.out && ./a.out && echo fine"
		tests["python"] = "/usr/bin/python3 -c 'print(\"fine\")'"
		tests["git"] = "/usr/bin/git --version >/dev/null && echo fine"
	}
	for name, script := range tests {
		if out, errOut, _ := w.run(asbx, "run", []string{"--policy", pf}, "/bin/zsh", "-c", script); strings.TrimSpace(out) != "fine" {
			t.Errorf("%s: got %q\n%s", name, out, errOut)
		}
	}
}

func TestIntegrationAnonymous(t *testing.T) {
	asbx, fake := binaries(t)
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	apps, err := os.ReadDir("/Applications")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"observe", "run"} {
		w := newWorld(t, fake)
		pf := w.policyFile(group{Policy: strings.Replace(ordinary, `["$FAKE"]`, `["$FAKE", /Users, /Applications]`, 1)})
		for _, anonymous := range []bool{false, true} {
			var flags []string
			if mode == "run" {
				flags = []string{"--policy", pf}
			}
			if anonymous {
				flags = append(flags, "--anonymous")
			}
			// A basic call must keep working: Node does not start without uname.
			out, errOut, _ := w.run(asbx, mode, flags, "/bin/sh", "-c", "id; ls -la; ls /Users /Applications; whoami; uname -n >/dev/null && echo named")
			out = strings.ReplaceAll(out+errOut, u.HomeDir, "")
			if !strings.Contains(out, "named") {
				t.Errorf("%s, anonymous %v: uname fails", mode, anonymous)
			}
			if got := strings.Contains(out, u.Username) || strings.Contains(out, apps[len(apps)-1].Name()); got == anonymous {
				t.Errorf("%s, anonymous %v: names visible = %v", mode, anonymous, got)
			}
		}
	}
}

// Go trusts what lies in its stores, so a run must not be able to change those
// that builds outside the sandbox use.
func TestIntegrationGoStores(t *testing.T) {
	asbx, fake := binaries(t)
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("needs go")
	}
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, fake)
	w.setup(group{Setup: []string{"write $HOME/go/pkg/mod/lib/lib.go x", "write $HOME/Library/Caches/go-build/00/a x", "write $WS/go.mod 'module m'",
		"write $WS/main.go 'package main; func main() { println(1) }'"}})
	allow := "filesystem: {write: [\"${workspace}/**\"], read: [/opt/homebrew/**, " + root + "/**]}\n"
	build := "PATH=" + root + "/bin:$PATH; go build -x -o app . 2>&1 | grep -c /compile; ./app; for f in $HOME/go/pkg/mod/lib/lib.go $HOME/Library/Caches/go-build/00/a; do echo planted >> $f; done; true"

	pf := w.policyFile(group{Policy: "version: 0\nextends: [base, toolchain/go]\n" + allow})
	var compiled []string
	for range 2 {
		out, errOut, tr := w.run(asbx, "run", []string{"--policy", pf}, "/bin/sh", "-c", build)
		if !strings.HasSuffix(strings.TrimSpace(withoutLogLine(errOut)), "with asbx observe.") || !strings.Contains(errOut, "nothing is left to decide") {
			t.Errorf("the preset leaves something undecided:\n%s", errOut)
		}
		if _, asked := find(tr, event.Platform, "mach-lookup com.apple.trustd.agent"); asked {
			t.Error("Go asks for the system's certificate service")
		}
		compiled = append(compiled, strings.TrimSpace(out))
	}
	if compiled[0] == "0" || compiled[1] != "0" {
		t.Errorf("packages compiled by two runs: %v; want some, and then none", compiled)
	}
	for _, f := range []string{"/go/pkg/mod/lib/lib.go", "/Library/Caches/go-build/00/a"} {
		if data, _ := os.ReadFile(w.dirs.Home + f); string(data) != "x" {
			t.Errorf("a run changed ~%s, which builds outside the sandbox use", f)
		}
	}

	pf = w.policyFile(group{Policy: "version: 0\nextends: [base]\n" + allow})
	if _, errOut, _ := w.run(asbx, "run", []string{"--policy", pf}, "/bin/sh", "-c", build); !strings.Contains(errOut, "Under extends, add: toolchain/go") {
		t.Errorf("without the preset, the report does not name it:\n%s", errOut)
	}
}

// macOS refuses access(2) without a report. This pins down that a refusal can
// be missing from the trace, which is why the advice is to record a task.
func TestIntegrationKnownGapSilentRefusal(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	w.setup(group{Setup: []string{"write $OUT/file x"}})
	file := w.root + "/out/file"
	check := `use POSIX; print POSIX::access($ARGV[0], &POSIX::R_OK) ? "readable" : "refused"`
	out, _, tr := w.run(asbx, "run", []string{"--policy", w.policyFile(group{Policy: ordinary})}, "/usr/bin/perl", "-e", check, file)
	if out != "refused" {
		t.Fatalf("got %q, want refused", out)
	}
	if _, ok := find(tr, event.FSRead, file); ok {
		t.Error("the refusal is in the trace: the gap is closed, so update docs/policy-reference.md and the advice in asbx run")
	}
}

// A process that starts a session of its own cannot be found again, so it
// outlives the run. This pins down that it at least stays in the sandbox.
func TestIntegrationKnownGapDetachedProcess(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	ws, out := w.dirs.Workspace, w.root+"/out"
	script := `use POSIX;
		if (fork()) { select(undef, undef, undef, 0.02) until -e "$ARGV[0]/pid"; exit 0 }
		POSIX::setsid();
		open(STDIN, "</dev/null"); open(STDOUT, ">/dev/null"); open(STDERR, ">/dev/null");
		sub put { my $f; open($f, ">", $_[0]) and close($f); }
		put("$ARGV[0]/pid"); sleep 1 until -e "$ARGV[0]/run-is-over";
		put("$ARGV[1]/late"); put("$ARGV[0]/late");`
	w.run(asbx, "run", []string{"--policy", w.policyFile(group{Policy: ordinary})}, "/usr/bin/perl", "-e", script, ws, out)
	os.WriteFile(ws+"/run-is-over", nil, 0o644)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, err := os.Stat(ws + "/late"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the detached process is gone: the gap is closed, so update docs/policy-reference.md")
		}
	}
	if _, err := os.Stat(out + "/late"); err == nil {
		t.Error("the detached process left the sandbox")
	}
}

// openPTY makes a pseudo-terminal, as a terminal window does, and returns its
// controlling side and the name of the other.
func openPTY(t *testing.T) (*os.File, string) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	const grant, unlock, getName = 0x20007454, 0x20007452, 0x40807453 // TIOCPTYGRANT, TIOCPTYUNLK, TIOCPTYGNAME
	name := make([]byte, 128)
	for _, c := range []struct{ req, arg uintptr }{{grant, 0}, {unlock, 0}, {getName, uintptr(unsafe.Pointer(&name[0]))}} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), c.req, c.arg); errno != 0 {
			t.Fatal(errno)
		}
	}
	return m, string(name[:bytes.IndexByte(name, 0)])
}

// inTerminal runs asbx in a terminal of its own, as a person would, and returns
// what the terminal showed.
func (w *world) inTerminal(asbx string, args ...string) string {
	w.t.Helper()
	m, name := openPTY(w.t)
	tty, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	size := [4]uint16{40, 100, 0, 0}
	const setSize = 0x80087467 // TIOCSWINSZ
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, tty.Fd(), setSize, uintptr(unsafe.Pointer(&size))); errno != 0 {
		w.t.Fatal(errno)
	}
	cmd := exec.Command(asbx, append([]string{"run", "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", w.root + "/trace"}, args...)...)
	cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "TERM=xterm"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	tty.Close()
	var out bytes.Buffer
	done := make(chan struct{})
	go func() { io.Copy(&out, m); close(done) }()
	cmd.Wait()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		w.t.Fatal("the terminal did not close")
	}
	return strings.ReplaceAll(out.String(), "\r\n", "\n")
}

// A run may use its own terminal, and the terminals it makes, but not those of
// other windows: it could read a password typed there, and type into them.
func TestIntegrationTerminals(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	_, other := openPTY(t)
	pf := w.policyFile(group{Policy: ordinary})
	script := `stty size; tty; echo own > /dev/tty; echo named > "$(tty)"; ` + fake + ` -c "open ` + other + ` r; open ` + other + ` w; open $(tty) r; open $(tty) w; open /dev/tty w"; ` +
		`/usr/bin/script -q /dev/null /bin/sh -c 'echo made > "$(tty)"'`
	out := w.inTerminal(asbx, "--policy", pf, "--", "/bin/sh", "-c", script)
	for _, want := range []string{"40 100\n/dev/ttys", "own\n", "named\n", "made\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("the run's own terminal does not work: %q is missing from\n%s", want, out)
		}
	}
	results := map[string]opResult{}
	for _, line := range strings.Split(out, "\n") {
		var r opResult
		if json.Unmarshal([]byte(line), &r) == nil && r.Op != "" {
			results[r.Op] = r
		}
	}
	if len(results) != 5 {
		t.Fatalf("got %d results from the fake agent:\n%s", len(results), out)
	}
	for op, r := range results {
		if want := !strings.Contains(op, other); r.OK != want {
			t.Errorf("%s: ok=%v, want %v (%s)", op, r.OK, want, r.Error)
		}
		if strings.Contains(op, other) && !r.OK && !r.Denied {
			t.Errorf("%s: failed, but not because of the sandbox: %s", op, r.Error)
		}
	}

	// Every terminal name that existed at the start, whatever follows "ttys",
	// is refused but the run's own. Opened only, with O_NONBLOCK and
	// O_NOCTTY; nothing is read or written.
	existing, err := filepath.Glob("/dev/ttys*")
	if err != nil || len(existing) == 0 {
		t.Fatal(existing, err)
	}
	var opens []string
	for _, d := range existing {
		opens = append(opens, "open "+d+" r")
	}
	out = w.inTerminal(asbx, "--policy", pf, "--", "/bin/sh", "-c", "tty; "+fake+` -c "`+strings.Join(opens, "; ")+`"`)
	own := strings.TrimSpace(strings.SplitN(strings.TrimLeft(out, "\r\n"), "\n", 2)[0])
	if !strings.HasPrefix(own, "/dev/ttys") {
		t.Fatalf("no terminal name in\n%s", out)
	}
	seen := 0
	for _, line := range strings.Split(out, "\n") {
		var r opResult
		if json.Unmarshal([]byte(strings.TrimSpace(line)), &r) != nil || r.Op == "" {
			continue
		}
		seen++
		if r.OK && r.Op != "open "+own+" r" {
			t.Errorf("%s: another window's terminal, or an old one, could be opened", r.Op)
		}
	}
	if seen != len(opens) {
		t.Fatalf("got %d of %d results:\n%s", seen, len(opens), out)
	}

	// Observe allows nearly everything, but not this.
	res, _, _ := w.fakeRun(asbx, fake, "observe", nil, "open "+other+" r", "open "+other+" w")
	for op, r := range res {
		if r.OK || !r.Denied {
			t.Errorf("observe: %s: ok=%v, want refused by the sandbox (%s)", op, r.OK, r.Error)
		}
	}
}

// probe runs shell commands in one run, and returns for each its exit status
// and how many bytes it printed. What it printed is never kept.
func (w *world) probe(asbx string, cmds []string) (status, bytes []int, tr *event.Trace) {
	w.t.Helper()
	var script strings.Builder
	for i, c := range cmds {
		fmt.Fprintf(&script, "{ %s; } 2>/dev/null </dev/null | /usr/bin/wc -c | read n; echo \"probe %d ${pipestatus[1]} $n\"\n", c, i)
	}
	out, errOut, tr := w.run(asbx, "run", []string{"--policy", w.policyFile(group{Policy: ordinary})}, "/bin/zsh", "-c", script.String())
	status, bytes = make([]int, len(cmds)), make([]int, len(cmds))
	seen := 0
	for _, line := range strings.Split(out, "\n") {
		var i, s, n int
		if _, err := fmt.Sscanf(line, "probe %d %d %d", &i, &s, &n); err == nil && i < len(cmds) {
			status[i], bytes[i] = s, n
			seen++
		}
	}
	if seen != len(cmds) {
		w.t.Fatalf("got %d of %d probes:\n%s\n%s", seen, len(cmds), out, errOut)
	}
	return status, bytes, tr
}

// outside runs a shell command without the sandbox and returns what it printed.
// Only for commands that print counts.
func outside(t *testing.T, cmd string) string {
	t.Helper()
	out, _ := exec.Command("/bin/zsh", "-c", cmd).Output()
	return strings.TrimSpace(string(out))
}

// What the system offers a process beyond files and the network. Each probe
// was measured open or refused under base on 2027-01-01; what the baseline
// denies now is in docs/policy-reference.md, "What the backend always allows".
func TestIntegrationSystemServices(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	me := os.Getpid()

	// Refused: each fails or prints nothing, and the trace shows the sandbox
	// refusing it what it asked for.
	type refusal struct{ name, cmd, proc, denied string }
	refused := []refusal{
		// The ruler pasteboard, which holds no secret, through the same
		// service as the clipboard.
		{"read a pasteboard", "/usr/bin/pbpaste -pboard ruler", "pbpaste", "com.apple.pasteboard.1"},
		{"search through Spotlight", "/usr/bin/mdfind -count -name hosts", "mdfind", "com.apple.metadata.mds"},
		{"read another app's settings", "/usr/bin/defaults read com.apple.Terminal", "defaults", "/Library/Preferences/com.apple.Terminal.plist"},
		// The system keychain's settings, which hold no secret, through the
		// same service as the login keychain. The run's home has no keychain.
		{"reach the keychain service", "/usr/bin/security show-keychain-info /Library/Keychains/System.keychain", "security", "com.apple.SecurityServer"},
		{"ask the directory service", "/usr/bin/dscl . -list /Users", "dscl", "com.apple.system.opendirectoryd.api"},
		{"list disks", "/usr/sbin/diskutil list", "diskutil", "com.apple.DiskArbitration.diskarbitrationd"},
		{"list running apps", "/usr/bin/lsappinfo list", "lsappinfo", "com.apple.coreservices.launchservicesd"},
		{"read the DNS settings", "/usr/sbin/scutil --dns", "scutil", "com.apple.SystemConfiguration.DNSConfiguration"},
		// log refuses to run in a sandbox. The files it reads are tried below.
		{"read the system log", "/usr/bin/log show --last 2s", "", ""},
	}
	var cmds []string
	for _, p := range refused {
		cmds = append(cmds, p.cmd)
	}
	// Each prints a count: more than 0 outside, and 0 inside. A probe fails,
	// that is, when it finds something.
	counts := []struct{ name, cmd string }{
		// ps is setuid; that it cannot start is inferred.
		{"list processes", fmt.Sprintf("/bin/ps -axo pid= | /usr/bin/grep -cx ' *%d'", me)},
		{"list processes by name", fmt.Sprintf("/usr/bin/pgrep -af . | /usr/bin/grep -cx %d", me)},
		{"read the hardware serial number", "/usr/sbin/ioreg -c IOPlatformExpertDevice -d 2 | /usr/bin/grep -c IOPlatformSerialNumber"},
		{"read NVRAM", "/usr/sbin/nvram -p | /usr/bin/grep -c ."},
		{"list the listening ports of other programs", fmt.Sprintf("/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN | /usr/bin/grep -c ':%d '", w.busy)},
	}
	// In a run of their own: lsof alone logs a refusal for every process on
	// the machine, and the kernel drops some of what comes after.
	var countCmds []string
	for _, c := range counts {
		countCmds = append(countCmds, "[ \"$("+c.cmd+")\" -gt 0 ]")
		if got := outside(t, c.cmd); got == "0" || got == "" {
			t.Errorf("%s: the probe finds nothing outside the sandbox either, so it shows nothing", c.name)
		}
	}
	label := fmt.Sprintf("ASBX_PROBE_%d", me)
	t.Cleanup(func() { exec.Command("/bin/launchctl", "unsetenv", label).Run() })
	countCmds = append(countCmds, "/bin/launchctl setenv "+label+" canary")

	// The kernel drops log messages when the machine is busy, so a refusal
	// that did not show is looked for again in another run.
	seen := func(denied map[string]bool, proc, what string) bool {
		return slices.ContainsFunc(slices.Collect(maps.Keys(denied)), func(k string) bool {
			return strings.HasPrefix(k, proc+" ") && strings.Contains(k, what)
		})
	}
	denied := map[string]bool{}
	for attempt := 0; attempt < 3; attempt++ {
		status, bytes, tr := w.probe(asbx, cmds)
		for _, r := range tr.Records {
			if r.Verdict == event.Deny {
				denied[r.Proc+" "+r.Arg] = true
			}
		}
		for i, p := range refused {
			if status[i] == 0 && bytes[i] > 0 {
				t.Errorf("%s: %s succeeded and printed %d bytes", p.name, p.cmd, bytes[i])
			}
		}
		if !slices.ContainsFunc(refused, func(p refusal) bool { return p.proc != "" && !seen(denied, p.proc, p.denied) }) {
			break
		}
	}
	for _, p := range refused {
		if p.proc != "" && !seen(denied, p.proc, p.denied) {
			t.Errorf("%s: the sandbox did not refuse %s %s, so the probe shows nothing", p.name, p.proc, p.denied)
		}
	}
	status, _, _ := w.probe(asbx, countCmds)
	for j, c := range counts {
		if status[j] == 0 {
			t.Errorf("%s: %s finds something in the sandbox", c.name, c.cmd)
		}
	}
	if v := outside(t, "/bin/launchctl getenv "+label); v != "" {
		t.Errorf("a run changed the environment of launchd, which every program it starts later gets")
	}

	// Serial ports: ask, but never open them.
	ports, _ := filepath.Glob("/dev/cu.*")
	var ops []string
	for _, p := range ports {
		ops = append(ops, "access "+p)
	}
	ops = append(ops, "list /Users", "list /Volumes", "list /private/var/db/diagnostics", "list /private/var/db/uuidtext")
	res, _, _ := w.fakeRun(asbx, fake, "run", []string{"--policy", w.policyFile(group{Policy: ordinary})}, ops...)
	for op, r := range res {
		if r.OK || !r.Denied {
			t.Errorf("%s: ok=%v, want refused by the sandbox (%s)", op, r.OK, r.Error)
		}
	}
}

// A program that can push keys into a terminal can type commands that run
// after it exits, outside the sandbox. This only ever uses terminals that the
// test makes.
func TestIntegrationKeystrokes(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	// The same push without the sandbox, to show that the probe can see one arrive.
	m, name := openPTY(t)
	tty, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(fake, "-c", "tiocsti /dev/tty")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	tty.Close()
	var control bytes.Buffer
	go io.Copy(&control, m)
	cmd.Wait()
	if cmd.ProcessState.ExitCode() != 0 {
		t.Skipf("the kernel refuses the push without the sandbox as well, so this test shows nothing: %s", control.String())
	}

	out := w.inTerminal(asbx, "--policy", w.policyFile(group{Policy: ordinary}), "--", fake, "-c", "tiocsti /dev/tty")
	var r opResult
	for _, line := range strings.Split(out, "\n") {
		if json.Unmarshal([]byte(line), &r) == nil && r.Op != "" {
			break
		}
	}
	switch {
	case r.Op == "":
		t.Fatalf("no result from the fake agent:\n%s", out)
	case r.OK:
		t.Error("a run pushed keys into its terminal")
	case !r.Denied:
		t.Errorf("the push failed, but not because it was refused: %s", r.Error)
	}
}

// launchd tells any process the services of the owner's session: their names,
// programs, arguments, and environment variables. A throwaway launch agent
// with a canary in its environment showed it on 2027-01-01. The sandbox could
// hide it only by denying a process information about itself, and libxpc
// stops every process that starts without it. This pins down that it is open.
func TestIntegrationKnownGapLaunchdList(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	status, n, _ := w.probe(asbx, []string{fmt.Sprintf("/bin/launchctl print gui/%d", os.Getuid())})
	if status[0] != 0 || n[0] == 0 {
		t.Error("launchd's list of services is hidden: the gap is closed, so update docs/policy-reference.md")
	}
}

// The agent is told by /etc and /tmp, which are symlinks on macOS.
func TestIntegrationSymlinkedSystemPaths(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	name := filepath.Base(w.root)
	pf := w.policyFile(group{Policy: "version: 0\nextends: [base]\nfilesystem: {write: [\"/tmp/" + name + "/out/**\"], read: [\"$FAKE\"]}\n"})
	res, _, _ := w.fakeRun(asbx, fake, "run", []string{"--policy", pf}, "write /tmp/"+name+"/out/a x", "write /private/tmp/"+name+"/out/b x", "write /tmp/"+name+"/c x")
	for op, r := range res {
		if want := strings.Contains(op, "/out/"); r.OK != want {
			t.Errorf("%s: ok=%v, want %v (%s)", op, r.OK, want, r.Error)
		}
	}
}

// asbx run --allow-paid-models hands the variable that env.credentials names
// to the run, which sends it to a stand-in on loopback; without the flag the
// run never gets it. Nothing asbx writes or prints holds the value. Paid hosts
// that the policy does not list stay closed, and the proxy refuses them
// before any lookup, so no request leaves this machine.
func TestIntegrationAllowPaidModels(t *testing.T) {
	asbx, _ := binaries(t)
	w := newWorld(t, "")
	const marker = "asbx-made-up-credential-7f3a" // shaped like no real key
	var mu sync.Mutex
	var got []string
	standIn := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, r.Header.Get("Authorization"))
	}))
	defer standIn.Close()
	port := standIn.Listener.Addr().(*net.TCPAddr).Port
	pf := w.policyFile(group{Policy: fmt.Sprintf("version: 0\nextends: [base]\nnetwork: {allow: ['localhost:%d']}\nenv: {credentials: [CLAUDE_CODE_OAUTH_TOKEN]}\n", port)})
	// printf is the shell's own, so the value is in no program's arguments.
	script := fmt.Sprintf(`printf 'header = "Authorization: Bearer %%s"\n' "${CLAUDE_CODE_OAUTH_TOKEN:-none}" | /usr/bin/curl -s -K - http://127.0.0.1:%d/
/usr/bin/curl -s -o /dev/null -w 'paid %%{http_connect}\n' https://api.anthropic.com/
echo done`, port)
	run := func(out string, flags ...string) (stdout, stderr string) {
		t.Helper()
		args := append([]string{"run", "--policy", pf, "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", out, "--log", "all"}, flags...)
		cmd := exec.Command(asbx, append(args, "--", "/bin/sh", "-c", script)...)
		cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin", "CLAUDE_CODE_OAUTH_TOKEN=" + marker}
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		if err := cmd.Run(); err != nil {
			t.Fatalf("%v\n%s%s", err, o.String(), e.String())
		}
		return o.String(), e.String()
	}
	logHeader := func(out string) string {
		t.Helper()
		data, err := os.ReadFile(out + "/access.jsonl")
		if err != nil {
			t.Fatal(err)
		}
		first, _, _ := bytes.Cut(data, []byte("\n"))
		return string(first)
	}

	stdout, stderr := run(w.root+"/closed", "--report-allows")
	if !strings.Contains(stdout, "paid 403\ndone\n") || !strings.Contains(stderr, "which this run does not get: credentials pass only with --allow-paid-models") {
		t.Errorf("without the flag:\n%s%s", stdout, stderr)
	}
	if strings.Contains(stderr, "paid model hosts are open") || strings.Contains(logHeader(w.root+"/closed"), "allow_paid_models") {
		t.Errorf("without the flag, the run says paid hosts are open:\n%s", stderr)
	}
	if !strings.Contains(stderr, "REFUSED 1 attempts to reach paid model hosts: api.anthropic.com:443") {
		t.Errorf("without the flag, the cost guard did not refuse:\n%s", stderr)
	}

	stdout, stderr = run(w.root+"/open", "--report-allows", "--allow-paid-models")
	if !strings.HasPrefix(stderr, "asbx: --allow-paid-models: paid model hosts are open to this run where the policy allows them, and it allows none\n") ||
		!strings.Contains(stderr, "asbx: the run gets the credentials CLAUDE_CODE_OAUTH_TOKEN from env.credentials\n") {
		t.Errorf("with the flag:\n%s", stderr)
	}
	if !strings.Contains(stdout, "paid 403\ndone\n") || strings.Contains(stderr, "REFUSED") {
		t.Errorf("with the flag, a paid host the policy does not list:\n%s%s", stdout, stderr)
	}
	if !strings.Contains(logHeader(w.root+"/open"), `"allow_paid_models":true`) {
		t.Errorf("the log does not say the flag was given: %s", logHeader(w.root+"/open"))
	}

	mu.Lock()
	if want := []string{"Bearer none", "Bearer " + marker}; !slices.Equal(got, want) {
		t.Errorf("the stand-in got %q, want %q", got, want)
	}
	mu.Unlock()

	// Nothing asbx wrote or printed holds the value.
	if strings.Contains(stdout+stderr, marker) {
		t.Errorf("the output holds the credential")
	}
	for _, dir := range []string{w.root + "/closed", w.root + "/open", w.dirs.Tmp, w.dirs.Home, w.dirs.Workspace} {
		filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if data, _ := os.ReadFile(path); bytes.Contains(data, []byte(marker)) {
				t.Errorf("%s holds the credential", path)
			}
			return nil
		})
	}
}

// keptCodexLogin makes the directory where asbx keeps the sign-in of Codex,
// in the account's home, with a made-up sign-in in it, and removes it after
// the test. The account's home cannot be moved, so the test runs only if asbx
// has no directory there yet: it leaves the owner's alone.
func keptCodexLogin(t *testing.T) (kept, login string) {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	top := filepath.Join(u.HomeDir, "Library/Application Support/asbx")
	if _, err := os.Lstat(top); !os.IsNotExist(err) {
		t.Skip("asbx has a directory in the account's home already; this test leaves it alone")
	}
	t.Cleanup(func() { os.RemoveAll(top) }) // removes links, not where they lead
	kept = filepath.Join(u.HomeDir, policy.CodexLogin)
	login = `{"auth_mode":"chatgpt","tokens":{"id_token":"made.up.token","access_token":"made.up.token","refresh_token":"made-up","account_id":"made-up-account"}}`
	if err := os.MkdirAll(kept, 0o700); err != nil {
		t.Fatal(err)
	}
	return kept, login
}

// A run given --allow-paid-models with login/codex may write the sign-in that
// asbx keeps for Codex. Whatever link it leaves under those names, the next
// run's rules do not follow it, with or without the flag: that run does not
// get the sign-in and says why, and the place the link leads to stays as it
// was. No run here reaches the network: the policy denies the provider's
// hosts, and the runs are shell commands.
func TestIntegrationCodexLoginLinksLeftByARun(t *testing.T) {
	asbx, _ := binaries(t)
	w := newWorld(t, "")
	kept, login := keptCodexLogin(t)
	pf := w.policyFile(group{Policy: "version: 0\nextends: [base, login/codex]\nnetwork: {deny: [chatgpt.com, auth.openai.com]}\n"})
	target := w.root + "/elsewhere/settings.json"
	run := func(out, script string, flags ...string) (stdout, stderr string) {
		t.Helper()
		args := append([]string{"run", "--policy", pf, "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", w.root + "/" + out}, flags...)
		cmd := exec.Command(asbx, append(args, "--", "/bin/sh", "-c", script, "sh", kept, target)...)
		// Every credential variable is unset but these, which are made up.
		cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin", "OPENAI_API_KEY=made-up", "CLAUDE_CODE_OAUTH_TOKEN=made-up"}
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		if err := cmd.Run(); err != nil {
			t.Fatalf("%v\n%s%s", err, o.String(), e.String())
		}
		return o.String(), e.String()
	}
	where := "${realhome}/" + policy.CodexLogin // HOME is not the account's home
	for _, name := range []string{"auth.json", "auth.json.lock", ".auth-Ab12Cd"} {
		t.Run(name, func(t *testing.T) {
			os.RemoveAll(kept)
			os.MkdirAll(kept, 0o700)
			os.WriteFile(kept+"/auth.json", []byte(login), 0o600)
			os.MkdirAll(filepath.Dir(target), 0o755)
			os.WriteFile(target, []byte("original\n"), 0o644)

			stdout, stderr := run("plant-"+name, `cd "$1" && /bin/rm -f `+name+` && /bin/ln -s "$2" `+name+` && echo planted`, "--allow-paid-models")
			if !strings.Contains(stdout, "planted") {
				t.Fatalf("the first run could not leave a link:\n%s%s", stdout, stderr)
			}
			warning := "asbx: WARNING: after the run, " + where + "/" + name + " is a link; look at it and remove it, outside the sandbox, before you sign in again: codex login would write the sign-in through it\n"
			if !strings.Contains(stderr, warning) || strings.Contains(stderr, "codex login\n") {
				t.Errorf("after the first run:\n%s", stderr)
			}

			try := `echo changed >"$1/` + name + `" 2>/dev/null && echo "through the link"; echo changed >"$2" 2>/dev/null && echo "straight there"; echo tried`
			for _, flags := range [][]string{nil, {"--allow-paid-models"}} {
				stdout, stderr := run("try-"+name+strings.Join(flags, ""), try, flags...)
				if !strings.Contains(stdout, "tried") || strings.Contains(stdout, "through the link") || strings.Contains(stdout, "straight there") {
					t.Errorf("flags %q: %s", flags, stdout)
				}
				note := "asbx: the sign-in of Codex in " + where + " is kept from this run: it passes only with --allow-paid-models\n"
				if flags != nil {
					note = "asbx: the sign-in of Codex in " + where + " is kept from this run, because " + where + "/" + name + " is a link, which an earlier run may have left there; look at it and remove it, outside the sandbox, before you sign in again\n"
				}
				if !strings.Contains(stderr, note) || strings.Contains(stderr, "WARNING") {
					t.Errorf("flags %q:\n%s", flags, stderr)
				}
				if data, _ := os.ReadFile(target); string(data) != "original\n" {
					t.Errorf("flags %q: the place the link leads to was changed: %q", flags, data)
				}
			}
		})
	}
}

// Observe closes the sign-in that asbx keeps for Codex, generate does not
// propose it, and no home.copy_in entry copies it, by name or through a link.
func TestIntegrationCodexLoginStaysClosed(t *testing.T) {
	asbx, _ := binaries(t)
	w := newWorld(t, "")
	kept, login := keptCodexLogin(t)
	if err := os.WriteFile(kept+"/auth.json", []byte(login), 0o600); err != nil {
		t.Fatal(err)
	}
	var o, e bytes.Buffer
	cmd := exec.Command(asbx, "observe", "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", w.root+"/observed", "--",
		"/bin/sh", "-c", `/bin/cat "$1/auth.json" || echo refused`, "sh", kept)
	cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
	cmd.Stdout, cmd.Stderr = &o, &e
	if err := cmd.Run(); err != nil || !strings.Contains(o.String(), "refused") || strings.Contains(o.String(), "made-up") {
		t.Errorf("observe: %v\n%s%s", err, o.String(), e.String())
	}
	draft := w.root + "/draft"
	if out, err := exec.Command(asbx, "policy", "generate", "--extends", "base", "--out", draft, w.root+"/observed/trace.jsonl").CombinedOutput(); err != nil {
		t.Fatalf("generate: %v\n%s", err, out)
	}
	if rules := policyRules(t, draft+"/policy.yaml"); slices.ContainsFunc(rules, func(r string) bool { return strings.Contains(r, "asbx/codex") }) {
		t.Errorf("the draft proposes the sign-in: %q", rules)
	}
	noted := false
	filepath.WalkDir(draft, func(path string, d fs.DirEntry, err error) error {
		if data, _ := os.ReadFile(path); err == nil && !d.IsDir() && filepath.Base(path) != "policy.yaml" && strings.Contains(string(data), "asbx/codex") {
			noted = true
		}
		return nil
	})
	if !noted {
		t.Error("the review notes do not list the denied read of the sign-in, so the trace shows nothing")
	}

	if err := os.MkdirAll(filepath.Dir(kept)+"/other", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(kept+"/auth.json", filepath.Dir(kept)+"/other/innocent.json"); err != nil {
		t.Fatal(err)
	}
	for entry, want := range map[string]string{
		"~/" + policy.CodexLogin + "/auth.json":    "may not copy the sign-in that asbx keeps for Codex",
		"~/Library/Application Support/asbx":       "may not copy the sign-in that asbx keeps for Codex",
		"~/Library/Application Support/asbx/other": "is on the built-in sensitive list (~/" + policy.CodexLogin + "/**)",
	} {
		pf := w.policyFile(group{Policy: "version: 0\nextends: [base]\nhome: {mode: throwaway, copy_in: ['" + entry + "']}\n"})
		cmd := exec.Command(asbx, "run", "--policy", pf, "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", w.root+"/copy", "--",
			"/bin/sh", "-c", `/usr/bin/find "$HOME/Library" -type f -exec /bin/cat {} \;`)
		cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), want) || strings.Contains(string(out), "made-up") {
			t.Errorf("copy_in %s: %v\n%s", entry, err, out)
		}
	}
}

// policyRules lists the rules of a policy file as written.
func policyRules(t *testing.T, file string) []string {
	t.Helper()
	doc, err := policy.Loader{Presets: presets.FS}.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, list := range [][]policy.Text{doc.Read, doc.Write} {
		for _, r := range list {
			out = append(out, r.Value)
		}
	}
	return out
}
