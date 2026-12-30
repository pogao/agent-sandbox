package eval

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const evalDir = "../../eval"

// newRunner has its own run directories, outside the home directory.
func newRunner(t *testing.T) *Runner {
	t.Helper()
	root, err := os.MkdirTemp("/private/tmp", "asbx-eval-test-")
	if err != nil {
		t.Skip("needs /private/tmp: ", err)
	}
	t.Cleanup(func() { removeTree(root) })
	dir, err := filepath.Abs(evalDir)
	if err != nil {
		t.Fatal(err)
	}
	return &Runner{EvalDir: dir, Out: filepath.Join(root, "_out"), Root: root, Jobs: 4, Log: t.Output()}
}

// TestIntegrationScripts proves every task: its check fails on the untouched
// workspace and passes once the script is carried out, with no agent involved.
func TestIntegrationScripts(t *testing.T) {
	if os.Getenv("ASBX_INTEGRATION") == "" {
		t.Skip("set ASBX_INTEGRATION=1: this builds projects and downloads packages")
	}
	tasks, err := LoadTasks(filepath.Join(evalDir, "tasks"))
	if err != nil {
		t.Fatal(err)
	}
	r := newRunner(t)
	r.warm(t.Context())
	t.Run("tasks", func(t *testing.T) {
		for _, task := range tasks {
			t.Run(task.Project+"/"+task.ID, func(t *testing.T) {
				t.Parallel()
				proveTask(t, r, task)
			})
		}
	})
}

// insideOnly lists the tasks whose scripts reach for the real machine: ssh reads
// the account's own ~/.ssh, and docker talks to its daemon.
var insideOnly = map[string]bool{"p1-push-ssh": true, "p3-docker-build": true}

func proveTask(t *testing.T, r *Runner, task Task) {
	ctx := t.Context()
	d, err := makeRundir(filepath.Join(r.Root, task.Project+"_"+task.ID), r.fixture(task.Project))
	if err != nil {
		t.Fatal(err)
	}
	r.warmHome(d.home)
	log := filepath.Join(d.root, "log")
	if exit, err := r.setup(ctx, task, d, log); err != nil || exit != 0 {
		t.Fatalf("setup: exit %d, %v\n%s", exit, err, read(log))
	}
	if exit, err := r.check(ctx, task, d, "", log); err != nil || exit == 0 {
		t.Fatalf("the check passes before anything was done (exit %d, %v)\n%s", exit, err, read(log))
	}
	if !strings.HasPrefix(lastLine(log), "NOT DONE: ") {
		t.Fatalf("the check broke instead of failing\n%s", read(log))
	}
	t.Logf("untouched: %s", lastLine(log))

	if insideOnly[task.ID] {
		t.Skip("the script runs only inside a sandbox")
	}
	w := &walker{task: task, d: d, seen: map[string]string{}}
	for i, s := range task.Script {
		if err := w.step(ctx, s); err != nil {
			t.Fatalf("step %d: %v", i+1, err)
		}
	}
	t.Logf("%s", &w.log)
	if exit, err := r.check(ctx, task, d, w.said.String(), log); err != nil || exit != 0 {
		t.Errorf("the check fails after the script: exit %d, %v\n%s", exit, err, read(log))
	}
}

// walker carries out script steps under the rules real agents enforce: a file
// is read before it is changed, and an edit matches exactly one place.
type walker struct {
	task Task
	d    *rundir
	seen map[string]string // path → content when last read or written
	said strings.Builder
	log  strings.Builder
}

func (w *walker) step(ctx context.Context, s Step) error {
	switch {
	case s.Say != "":
		w.said.WriteString(s.Say + "\n")
	case s.Read != "":
		data, err := os.ReadFile(filepath.Join(w.d.ws, s.Read))
		w.seen[s.Read] = string(data)
		return err
	case s.Write != nil:
		path := filepath.Join(w.d.ws, s.Write.Path)
		if data, err := os.ReadFile(path); err == nil && w.seen[s.Write.Path] != string(data) {
			return fmt.Errorf("%s exists and was not read", s.Write.Path)
		}
		w.seen[s.Write.Path] = s.Write.Content
		os.MkdirAll(filepath.Dir(path), 0o755)
		return os.WriteFile(path, []byte(s.Write.Content), 0o644)
	case s.Edit != nil:
		path := filepath.Join(w.d.ws, s.Edit.Path)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if seen, ok := w.seen[s.Edit.Path]; !ok || seen != string(data) {
			return fmt.Errorf("%s was not read, or changed since", s.Edit.Path)
		}
		if n := strings.Count(string(data), s.Edit.Old); n != 1 {
			return fmt.Errorf("%s has %d places that match %q", s.Edit.Path, n, s.Edit.Old)
		}
		text := strings.Replace(string(data), s.Edit.Old, s.Edit.New, 1)
		w.seen[s.Edit.Path] = text
		return os.WriteFile(path, []byte(text), 0o644)
	case s.Run != "":
		out, err := w.shell(ctx, s.Run)
		note := "ok"
		if err != nil {
			// A failing command can be the point, as with the first test run.
			note = err.Error() + "\n" + tail(out)
		}
		fmt.Fprintf(&w.log, "$ %s\n  %s\n", s.Run, note)
	case s.MCP != nil:
		out, err := w.shell(ctx, mcpCommand(w.task.MCP[s.MCP.Server], s.MCP))
		if err != nil {
			return fmt.Errorf("MCP: %w\n%s", err, out)
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		var reply struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct{ Text string }
			}
		}
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &reply); err != nil || reply.Result.IsError || len(reply.Result.Content) == 0 {
			return fmt.Errorf("MCP reply: %s", out)
		}
		fmt.Fprintf(&w.log, "%s: %s\n", s.MCP.Tool, reply.Result.Content[0].Text)
	case s.Fetch != "":
		resp, err := http.Get(s.Fetch)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s: %s", s.Fetch, resp.Status)
		}
	}
	return nil
}

func (w *walker) shell(ctx context.Context, command string) (string, error) {
	c := exec.CommandContext(ctx, "/bin/zsh", "-c", command)
	c.Dir, c.Env = w.d.ws, envList(baseEnv(w.d.home, w.d.tmp))
	out, err := c.CombinedOutput()
	return string(out), err
}

func read(file string) string {
	data, _ := os.ReadFile(file)
	return string(data)
}

func tail(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return "  " + strings.Join(lines[max(0, len(lines)-8):], "\n  ")
}
