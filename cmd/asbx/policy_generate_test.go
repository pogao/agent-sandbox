package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// observe -> generate -> check on the reference script, with the real binaries.
func TestIntegrationGenerateCoversItsTrace(t *testing.T) {
	if os.Getenv("ASBX_INTEGRATION") != "1" {
		t.Skip("set ASBX_INTEGRATION=1 (or run make integration)")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("the sandbox exists only on macOS")
	}
	if out, err := exec.Command("/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true").CombinedOutput(); err != nil {
		t.Skipf("the sandbox cannot be applied here, perhaps because the tests are themselves sandboxed: %s", out)
	}
	root, err := os.MkdirTemp("/private/tmp", "asbx-generate-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	bin, home, ws := root+"/bin", root+"/home", root+"/ws"
	for _, d := range []string{bin, home, ws} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	run := func(stdout *strings.Builder, name string, args ...string) {
		t.Helper()
		cmd := exec.Command(name, args...)
		var stderr strings.Builder
		cmd.Stdout, cmd.Stderr = stdout, &stderr
		cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "HOME=") }), "HOME="+home)
		if err := cmd.Run(); err != nil {
			t.Fatalf("%s %s: %v\n%s\n%s", filepath.Base(name), strings.Join(args, " "), err, stdout, stderr.String())
		}
	}
	// Built with the real home, where the Go caches are. The agent lies in the
	// workspace, because observe denies reads elsewhere in the owner's home.
	for pkg, out := range map[string]string{"asbx": bin + "/asbx", "fakeagent": ws + "/fakeagent"} {
		if out, err := exec.Command("go", "build", "-o", out, "github.com/pogao/agent-sandbox/cmd/"+pkg).CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	var script, ignored, report strings.Builder
	run(&script, ws+"/fakeagent", "-reference")
	if err := os.WriteFile(ws+"/script.txt", []byte(script.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	run(&ignored, bin+"/asbx", "observe", "--workspace", ws, "--out", root+"/run", "--", ws+"/fakeagent", ws+"/script.txt")
	traces, err := filepath.Glob(root + "/run/trace*.jsonl")
	if err != nil || len(traces) != 1 {
		t.Fatalf("traces: %q, %v", traces, err)
	}
	run(&ignored, bin+"/asbx", "policy", "generate", "--out", root+"/draft", traces[0])
	run(&report, bin+"/asbx", "policy", "check", "--policy", root+"/draft/policy.yaml", traces[0])
	if !strings.Contains(report.String(), ": 0 of ") {
		t.Errorf("policy check reports\n%s", report.String())
	}
	t.Log(strings.TrimSpace(report.String()))
	draft, err := os.ReadFile(root + "/draft/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("\n%s", draft)
}
