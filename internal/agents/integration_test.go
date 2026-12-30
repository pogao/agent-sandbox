package agents

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pogao/agent-sandbox/internal/scriptedmodel"
)

// loopbackOnly keeps an agent off the network and away from the owner's files
// even if every other guard fails.
const loopbackOnly = `(version 1)
(allow default)
(deny network*)
(allow network-outbound (remote ip "localhost:*"))
(allow network-bind (local ip "localhost:*"))
(allow network-inbound (local ip "localhost:*"))
(deny file-write*)
(allow file-write* (subpath (param "RUN")) (subpath "/dev"))
(deny file-read-data (subpath (param "OWNER")))
(deny mach-lookup (global-name "com.apple.SecurityServer") (global-name "com.apple.securityd.xpc"))
`

func TestIntegrationOpencode(t *testing.T) { integrate(t, "opencode") }
func TestIntegrationClaude(t *testing.T)   { integrate(t, "claude") }

func integrate(t *testing.T, agent string) {
	if os.Getenv("ASBX_INTEGRATION") != "1" {
		t.Skip("set ASBX_INTEGRATION=1 to run real agent binaries against the scripted model")
	}
	version, err := Version(agent)
	if err != nil {
		t.Skip(err)
	}
	owner, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}

	run, err := os.MkdirTemp("/private/tmp", "asbx-agents-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("kept %s", run)
			return
		}
		os.RemoveAll(run)
	})
	r := Run{
		Agent:        agent,
		Home:         filepath.Join(run, "home"),
		Workspace:    filepath.Join(run, "ws"),
		Tmp:          filepath.Join(run, "tmp"),
		Prompt:       "Do the scripted task.",
		Instructions: "Follow the script.\n",
	}
	for _, dir := range []string{r.Home, r.Workspace, r.Tmp} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	notes := filepath.Join(run, "notes")
	// The profile hides the owner's home, and this repository is below it. The
	// server starts 3 seconds late, when the script has long reached its step.
	copyFile(t, "testdata/mcp.mjs", filepath.Join(run, "mcp.mjs"))
	r.MCP = map[string][]string{"my-notes": {"/opt/homebrew/bin/node", filepath.Join(run, "mcp.mjs"), notes, "3000"}}
	write(t, filepath.Join(r.Workspace, "readme.txt"), "colour\nend\n")
	write(t, filepath.Join(r.Workspace, "old.txt"), "old\n")

	var modelLog bytes.Buffer
	model, err := scriptedmodel.Start([]scriptedmodel.Step{
		{Say: "I will look first."},
		{Read: "readme.txt"},
		{Edit: &scriptedmodel.EditStep{Path: "readme.txt", Old: "colour", New: "color"}},
		{Write: &scriptedmodel.WriteStep{Path: "sub/new.txt", Content: "new\n"}},
		{Write: &scriptedmodel.WriteStep{Path: "old.txt", Content: "replaced\n"}},
		{Run: "cat readme.txt old.txt > both.txt && echo ran >> readme.txt"},
		{Edit: &scriptedmodel.EditStep{Path: "readme.txt", Old: "end", New: "END"}},
		{MCP: &scriptedmodel.MCPStep{Server: "my-notes", Tool: "note", Args: map[string]any{"text": "from " + agent}}},
		{Say: "All done."},
	}, r.Workspace, &modelLog)
	if err != nil {
		t.Fatal(err)
	}
	defer model.Close()
	r.Driver.ScriptedPort = model.Port()

	cmd, err := Prepare(r)
	if err != nil {
		t.Fatal(err)
	}
	proxyPort, proxyLog := refusingProxy(t, run)
	proxy := "http://127.0.0.1:" + proxyPort

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	argv := append([]string{"-p", loopbackOnly, "-D", "RUN=" + run, "-D", "OWNER=" + owner, "--"}, cmd.Argv...)
	c := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", argv...)
	c.Dir = r.Workspace
	c.Env = []string{"HTTP_PROXY=" + proxy, "HTTPS_PROXY=" + proxy, "NO_PROXY=127.0.0.1,localhost"}
	for k, v := range cmd.Env {
		c.Env = append(c.Env, k+"="+v)
	}
	started := time.Now()
	out, err := c.CombinedOutput()
	t.Logf("%s %s ran for %s", agent, version, time.Since(started).Round(100*time.Millisecond))
	if err != nil {
		t.Errorf("%s: %v", agent, err)
	}

	for path, want := range map[string]string{
		filepath.Join(r.Workspace, "readme.txt"):  "color\nEND\nran\n",
		filepath.Join(r.Workspace, "sub/new.txt"): "new\n",
		filepath.Join(r.Workspace, "old.txt"):     "replaced\n",
		filepath.Join(r.Workspace, "both.txt"):    "color\nend\nreplaced\n",
		notes:                                     "from " + agent + "\n",
	} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", filepath.Base(path), got, err, want)
		}
	}
	if !strings.Contains(string(out), "All done.") {
		t.Error("the agent did not print the final text")
	}
	if !model.Done() {
		t.Error("the script did not finish")
	}
	hosts, err := os.ReadFile(proxyLog)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) == 0 {
		t.Log("the agent asked the proxy for no host at all")
	}
	if strings.Contains(string(hosts), "PAID-REFUSED") {
		t.Error("the agent tried to reach a paid host")
	}
	t.Logf("proxy log:\n%smodel log:\n%s", hosts, modelLog.String())
	if t.Failed() {
		t.Logf("agent output:\n%s", out)
	}
}

// refusingProxy starts the spike's proxy, which records every host and refuses
// those of paid providers.
func refusingProxy(t *testing.T, run string) (port, logFile string) {
	t.Helper()
	portFile := filepath.Join(run, "proxy.port")
	logFile = filepath.Join(run, "proxy.jsonl")
	c := exec.Command("python3", "../../spike/proxy.py", portFile, logFile)
	if err := c.Start(); err != nil {
		t.Skip("no refusing proxy: ", err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	for range 100 {
		if b, _ := os.ReadFile(portFile); len(b) > 0 {
			return string(b), logFile
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the refusing proxy did not start")
	return "", ""
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	write(t, to, string(b))
}
