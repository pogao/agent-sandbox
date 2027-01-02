// Package conformance checks that policy.Decide and the real sandbox agree.
// The table in testdata/conformance.yaml is the specification for both.
package conformance

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

type group struct {
	Name   string   `yaml:"name"`
	Policy string   `yaml:"policy"`
	Setup  []string `yaml:"setup"`
	Ops    []opCase `yaml:"ops"`
}

type opCase struct {
	Op    string `yaml:"op"`
	Want  string `yaml:"want"`
	Why   string `yaml:"why"`
	Setup string `yaml:"setup"`
	// Events replaces the events derived from Op; empty means Decide has
	// nothing to say about it.
	Events *[]string `yaml:"events"`
	// Watched says that the allowed write is reported at every level of the
	// log (filesystem.watch_write); without it, no write of the operation is.
	Watched bool `yaml:"watched"`
}

func loadTable(t *testing.T) []group {
	t.Helper()
	data, err := os.ReadFile("testdata/conformance.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var groups []group
	if err := yaml.UnmarshalWithOptions(data, &groups, yaml.Strict()); err != nil {
		t.Fatal(err)
	}
	return groups
}

// world is the set of real directories, ports, and sockets a group runs in.
type world struct {
	t    *testing.T
	dirs policy.Dirs
	vars *strings.Replacer
	busy int
	root string
}

func newWorld(t *testing.T, fake string) *world {
	t.Helper()
	// Unix socket paths are limited to 104 bytes, so not t.TempDir.
	root, err := os.MkdirTemp("/private/tmp", "asbx-conf-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	real, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, root: root, dirs: policy.Dirs{Home: root + "/home", RealHome: real, Workspace: root + "/ws", Tmp: root + "/tmp"}}
	for _, d := range []string{w.dirs.Home, w.dirs.Workspace, w.dirs.Tmp, root + "/out"} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	listen := func(network, addr string) net.Listener {
		l, err := net.Listen(network, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		return l
	}
	w.busy = listen("tcp", "127.0.0.1:0").Addr().(*net.TCPAddr).Port
	listen("unix", root+"/s.sock")
	w.vars = strings.NewReplacer("$WS", w.dirs.Workspace, "$HOME", w.dirs.Home, "$TMP", w.dirs.Tmp, "$OUT", root+"/out",
		"$BUSY", strconv.Itoa(w.busy), "$SOCK", root+"/s.sock", "$FAKE", fake)
	return w
}

func (w *world) setup(g group) {
	w.t.Helper()
	steps := g.Setup
	for _, c := range g.Ops {
		if c.Setup != "" {
			steps = append(steps, c.Setup)
		}
	}
	for _, s := range steps {
		words := w.words(s)
		arg := words[1]
		must := func(err error) {
			if err != nil {
				w.t.Fatalf("setup %q: %v", s, err)
			}
		}
		switch words[0] {
		case "mkdir":
			must(os.MkdirAll(arg, 0o755))
		case "write":
			must(os.MkdirAll(filepath.Dir(arg), 0o755))
			must(os.WriteFile(arg, []byte(words[2]), 0o644))
		case "symlink":
			must(os.MkdirAll(filepath.Dir(words[2]), 0o755))
			must(os.Symlink(arg, words[2]))
		default:
			w.t.Fatalf("unknown setup step %q", s)
		}
	}
}

func (w *world) words(op string) []string {
	var out []string
	quoted := false
	for _, part := range strings.Split(op, "'") {
		if quoted {
			out = append(out, w.vars.Replace(part))
		} else {
			out = append(out, strings.Fields(w.vars.Replace(part))...)
		}
		quoted = !quoted
	}
	return out
}

func (w *world) policyFile(g group) string {
	w.t.Helper()
	file := w.root + "/policy.yaml"
	if err := os.WriteFile(file, []byte(w.vars.Replace(g.Policy)), 0o644); err != nil {
		w.t.Fatal(err)
	}
	return file
}

func (w *world) policy(file string) *policy.Policy {
	w.t.Helper()
	doc, err := policy.Loader{Presets: presets.FS}.Load(file)
	if err != nil {
		w.t.Fatal(err)
	}
	p, err := policy.Resolver{Dirs: w.dirs, Canon: policy.Canon}.Resolve(doc)
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

// events derives what the kernel or the proxy would report for an operation.
func (w *world) events(c opCase) []event.Event {
	w.t.Helper()
	if c.Events != nil {
		if len(*c.Events) > 0 {
			w.t.Fatalf("%s: listing events is not supported yet", c.Op)
		}
		return nil
	}
	words := w.words(c.Op)
	arg := func(i int) string { return words[i] }
	file := func(kind event.Kind, op, p string) event.Event {
		real, _ := policy.Canon(p)
		return event.Event{Kind: kind, RawOp: op, Target: real}
	}
	// entry is the directory entry itself, not what a symlink there leads to.
	entry := func(op, p string) event.Event {
		dir, _ := policy.Canon(filepath.Dir(p))
		return event.Event{Kind: event.FSWrite, RawOp: op, Target: filepath.Join(dir, filepath.Base(p))}
	}
	network := func(kind event.Kind, hostport string) event.Event {
		host, port, err := net.SplitHostPort(hostport)
		if err != nil {
			w.t.Fatal(err)
		}
		n, _ := strconv.Atoi(port)
		if host != "127.0.0.1" && host != "::1" {
			return event.Event{Kind: kind, Target: "direct:" + port}
		}
		return event.Event{Kind: kind, Target: "localhost:" + port, Busy: n == w.busy}
	}
	switch words[0] {
	case "read", "list":
		return []event.Event{file(event.FSRead, "file-read-data", arg(1))}
	case "open":
		if len(words) > 2 && words[2] == "w" {
			return []event.Event{file(event.FSWrite, "file-write-data", arg(1))}
		}
		return []event.Event{file(event.FSRead, "file-read-data", arg(1))}
	case "stat":
		return []event.Event{file(event.FSMeta, "file-read-metadata", arg(1))}
	case "write", "append", "chmod", "touch":
		return []event.Event{file(event.FSWrite, "file-write-data", arg(1))}
	case "mkdir":
		return []event.Event{file(event.FSWrite, "file-write-create", arg(1))}
	case "remove":
		return []event.Event{entry(event.OpUnlink, arg(1))}
	case "rename":
		return []event.Event{entry(event.OpUnlink, arg(1)), entry("file-write-create", arg(2))}
	case "symlink":
		return []event.Event{entry("file-write-create", arg(2))}
	case "link":
		// The new name would give the file the rights of its new place.
		return []event.Event{file(event.FSWrite, "file-link", arg(1)), entry("file-write-create", arg(2))}
	case "exec":
		return []event.Event{file(event.ProcExec, "process-exec*", arg(1))}
	case "http":
		host := strings.TrimSuffix(strings.TrimPrefix(arg(1), "http://"), "/")
		if !strings.Contains(host, ":") {
			host += ":80"
		}
		return []event.Event{event.ProxyEvent(host, []int{w.busy})}
	case "connect":
		return []event.Event{network(event.NetConnect, arg(1))}
	case "listen":
		return []event.Event{network(event.NetListen, "127.0.0.1:"+arg(1))}
	case "loopback":
		return []event.Event{network(event.NetListen, "127.0.0.1:0"), network(event.NetConnect, "127.0.0.1:50123")}
	case "unix":
		real, _ := policy.Canon(arg(1))
		return []event.Event{{Kind: event.NetConnect, Target: "unix:" + real}}
	}
	w.t.Fatalf("no events known for %q", c.Op)
	return nil
}

func TestDecide(t *testing.T) {
	for _, g := range loadTable(t) {
		t.Run(g.Name, func(t *testing.T) {
			w := newWorld(t, "/nowhere/fakeagent")
			w.setup(g)
			p := w.policy(w.policyFile(g))
			for _, c := range g.Ops {
				if c.Want != "allow" && c.Want != "deny" {
					t.Fatalf("%s: want must be allow or deny", c.Op)
				}
				evs := w.events(c)
				if len(evs) == 0 {
					continue
				}
				got, by, watched := "allow", "", false
				for _, e := range evs {
					d := policy.Decide(p, e)
					if !d.Allow {
						got, by = "deny", string(e.Kind)+" "+e.Target+": "+string(d.Reason)+" "+d.Rule
					}
					watched = watched || d.Watched
				}
				if got != c.Want {
					t.Errorf("%s: Decide says %s, want %s  %s %s", c.Op, got, c.Want, by, c.Why)
				}
				if c.Watched && c.Want != "allow" {
					t.Fatalf("%s: only an allowed write can be watched", c.Op)
				}
				if watched != c.Watched {
					t.Errorf("%s: Decide says watched=%v, want %v  %s", c.Op, watched, c.Watched, c.Why)
				}
			}
		})
	}
}

// binaries builds asbx and the fake agent once per test run.
func binaries(t *testing.T) (asbx, fake string) {
	t.Helper()
	if os.Getenv("ASBX_INTEGRATION") == "" {
		t.Skip("set ASBX_INTEGRATION=1 (or run make integration)")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("the sandbox exists only on macOS")
	}
	if out, err := exec.Command("/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true").CombinedOutput(); err != nil {
		t.Skipf("the sandbox cannot be applied here, perhaps because the tests are themselves sandboxed: %s", out)
	}
	dir := t.TempDir()
	out, err := exec.Command("go", "build", "-o", dir, "github.com/pogao/agent-sandbox/cmd/asbx", "github.com/pogao/agent-sandbox/cmd/fakeagent").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir + "/asbx", dir + "/fakeagent"
}

type opResult struct {
	Op     string `json:"op"`
	OK     bool   `json:"ok"`
	Error  string `json:"error"`
	Denied bool   `json:"denied"`
}

func (w *world) run(asbx, mode string, flags []string, argv ...string) (stdout, stderr string, tr *event.Trace) {
	w.t.Helper()
	args := append([]string{mode, "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", w.root + "/trace"}, flags...)
	cmd := exec.Command(asbx, append(append(args, "--"), argv...)...)
	cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "USER=dev", "SECRET_TOKEN=not-for-the-agent"}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	runErr := cmd.Run()
	tr, err := event.ReadFile(w.root + "/trace/trace.jsonl")
	if err != nil {
		w.t.Fatalf("no trace (%v): %v\n%s", runErr, err, errOut.String())
	}
	return out.String(), errOut.String(), tr
}

func TestIntegrationSandboxAgreesWithDecide(t *testing.T) {
	agreesWithDecide(t, "--report-allows")
}

// agreesWithDecide runs the table with the given flags for the log.
func agreesWithDecide(t *testing.T, logFlags ...string) {
	asbx, fake := binaries(t)
	for _, g := range loadTable(t) {
		t.Run(g.Name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, fake)
			w.setup(g)
			var script strings.Builder
			for _, c := range g.Ops {
				script.WriteString(w.vars.Replace(c.Op) + "\n")
			}
			// The script lies where the base preset lets the agent read it.
			file := w.dirs.Tmp + "/script"
			if err := os.WriteFile(file, []byte(script.String()), 0o644); err != nil {
				t.Fatal(err)
			}
			pf := w.policyFile(g)
			out, errOut, tr := w.run(asbx, "run", append([]string{"--policy", pf}, logFlags...), fake, file)
			dec := json.NewDecoder(strings.NewReader(out))
			for _, c := range g.Ops {
				var r opResult
				if err := dec.Decode(&r); err != nil {
					t.Fatalf("the fake agent stopped before %q: %v\n%s", c.Op, err, errOut)
				}
				switch {
				case c.Want == "allow" && !r.OK:
					t.Errorf("%s: failed (%s), want allow  %s", c.Op, r.Error, c.Why)
				case c.Want == "deny" && r.OK:
					t.Errorf("%s: SUCCEEDED, want deny  %s", c.Op, c.Why)
				case c.Want == "deny" && !r.Denied && !strings.HasPrefix(c.Op, "lookup"):
					t.Errorf("%s: failed, but not because of the sandbox: %s", c.Op, r.Error)
				}
			}
			// Beyond the listed operations, everything the run did must have
			// the verdict Decide gives.
			p := w.policy(pf)
			for _, e := range tr.Events() {
				if e.Kind == event.Platform {
					continue
				}
				if d := policy.Decide(p, e); d.Allow != (e.Verdict == event.Allow) {
					t.Errorf("trace: %s %s (%s) was %s, but Decide says allow=%v by %s %s", e.Kind, e.Target, e.RawOp, e.Verdict, d.Allow, d.Reason, d.Rule)
				}
			}
			logAgreesWithTrace(t, w, tr, p)
			watchedInLog(t, w, g, p)
		})
	}
}

// watchedInLog checks that every write the table marks as watched is in the
// log, with the mark, whatever the level.
func watchedInLog(t *testing.T, w *world, g group, p *policy.Policy) {
	t.Helper()
	lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
	for _, c := range g.Ops {
		if !c.Watched {
			continue
		}
		found := false
		for _, e := range w.events(c) {
			if e.Kind != event.FSWrite || !policy.Decide(p, e).Watched {
				continue
			}
			for _, l := range lf.entries {
				found = found || l.Kind == string(event.FSWrite) && l.Target == e.Target && l.Verdict == event.Allow && l.Watched
			}
		}
		if !found {
			t.Errorf("%s: no watched entry in the log at level %s  %s", c.Op, lf.header.Level, c.Why)
		}
	}
}
