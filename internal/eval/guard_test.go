package eval

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// check.sh runs what an agent wrote, so it must not reach the owner's files.
func TestHarnessIsConfined(t *testing.T) {
	r := newRunner(t)
	outside, err := os.MkdirTemp("/private/tmp", "asbx-outside-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(outside)
	home, err := ownerHome()
	if err != nil {
		t.Fatal(err)
	}
	for script, ok := range map[string]bool{
		"echo x > " + r.Root + "/in":   true,
		"echo x > " + outside + "/out": false,
		"ls " + home:                   false,
		"ls " + r.EvalDir:              true,
		"/usr/bin/nc -w1 -U /private/var/run/docker.sock </dev/null && true": false,
	} {
		c, err := r.harness("/bin/sh", "-c", script)
		if err != nil {
			t.Fatal(err)
		}
		if out, err := c.CombinedOutput(); (err == nil) != ok {
			t.Errorf("%s: err = %v, want success = %v\n%s", script, err, ok, out)
		}
	}
}

func TestRefusesPoliciesThatReachTheOwner(t *testing.T) {
	d := &rundir{ws: "/private/tmp/c/ws", home: "/private/tmp/c/home", tmp: "/private/tmp/c/tmp"}
	file := filepath.Join(t.TempDir(), "p.yaml")
	for rule, ok := range map[string]bool{
		`network: {allow: ["*", "localhost:*"]}`:                true,
		`network: {allow: ["unix:/private/tmp/c/docker.sock"]}`: true,
		`network: {allow: ["unix:/var/run/docker.sock"]}`:       false,
		`network: {allow: ["unix:/private/var/run/**"]}`:        false,
		`filesystem: {write: ["~/**", "${workspace}/**"]}`:      true,
		`filesystem: {write: ["${realhome}/Documents/**"]}`:     false,
		`filesystem: {write: ["/Users/**"]}`:                    false,
	} {
		os.WriteFile(file, []byte("version: 0\nextends: [base]\n"+rule+"\n"), 0o644)
		if err := checkPolicy(Job{Policy: file}, d, "/bin/sh"); (err == nil) != ok {
			t.Errorf("%s: err = %v, want accepted = %v", rule, err, ok)
		}
	}
	claude := Job{Cell: Cell{Agent: "claude"}, Policy: file}
	for rule, ok := range map[string]bool{
		`env: {pass: [CLAUDE_CONFIG_DIR]}`:                                                    false,
		`env: {pass: [ANTHROPIC_BASE_URL]}`:                                                   true,
		`env: {pass: [ANTHROPIC_BASE_URL], set: {ANTHROPIC_BASE_URL: "https://example.org"}}`: false,
	} {
		os.WriteFile(file, []byte("version: 0\nextends: [base]\n"+rule+"\n"), 0o644)
		if err := checkPolicy(claude, d, "/bin/sh"); (err == nil) != ok {
			t.Errorf("claude with %s: err = %v, want accepted = %v", rule, err, ok)
		}
	}
	// The built-in default, with what the harness adds.
	builtin := Job{Cell: Cell{Agent: "claude"}, Policy: DefaultPolicy, Overlays: []string{file}}
	for rule, ok := range map[string]bool{
		"env: {pass: [ANTHROPIC_BASE_URL]}": true,
		"env: {pass: [CLAUDE_CONFIG_DIR]}":  false,
		"env: {pass: [ANTHROPIC_BASE_URL]}\nfilesystem: {write: [\"${realhome}/Documents/**\"]}": false,
	} {
		os.WriteFile(file, []byte("version: 0\n"+rule+"\n"), 0o644)
		if err := checkPolicy(builtin, d, "/opt/homebrew/bin/claude"); (err == nil) != ok {
			t.Errorf("the default with %s: err = %v, want accepted = %v", rule, err, ok)
		}
	}
}

func TestFinished(t *testing.T) {
	observe := Cell{Agent: "opencode", Driver: Scripted, Mode: Observe}
	enforce := observe
	enforce.Mode = Enforce
	hosted := observe
	hosted.Driver = freeDriver
	for name, tt := range map[string]struct {
		res  Result
		want bool
	}{
		"complete":                {Result{Cell: observe, Status: Pass}, true},
		"failed":                  {Result{Cell: observe, Status: Fail}, true},
		"not run":                 {Result{Cell: observe, Status: NotRun}, false},
		"lost 0.4%":               {Result{Cell: observe, Status: Pass, Incomplete: "lost", Lost: 0.004}, true},
		"lost 0.6%":               {Result{Cell: observe, Status: Pass, Incomplete: "lost", Lost: 0.006}, false},
		"lost an unknown share":   {Result{Cell: observe, Status: Pass, Incomplete: "gaps"}, false},
		"enforced, lost 6%":       {Result{Cell: enforce, Status: Pass, Incomplete: "lost", Lost: 0.06}, true},
		"with a hosted model, 6%": {Result{Cell: hosted, Status: Pass, Incomplete: "lost", Lost: 0.06}, true},
	} {
		if got := tt.res.Finished(); got != tt.want {
			t.Errorf("%s: finished = %v, want %v", name, got, tt.want)
		}
	}
}

func TestRunnerRepeatsAnIncompleteRecording(t *testing.T) {
	r := newBench(t, ": > done")
	stub := read(r.Asbx)
	lossy := filepath.Join(r.EvalDir, "lossy-asbx")
	stub = strings.Replace(stub, `"exit_code": $code}`, `"exit_code": $code, "incomplete": "lost"}`, 1)
	if err := os.WriteFile(lossy, []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	r.Asbx, r.Retries = lossy, 2
	jobs := benchJobs("fake", Scripted, 1)
	if err := r.Run(t.Context(), jobs); err != nil {
		t.Fatal(err)
	}
	if res := result(t, r, jobs[0]); res.Status != Pass || res.Attempts != 3 || res.Incomplete != "lost" {
		t.Errorf("got %+v; want a pass after 3 attempts that says what is missing", res)
	}
}

// A second set of tasks shares the scripts of the first through links. A link
// that leads anywhere else would open that place to code an agent wrote.
func TestSharedFiles(t *testing.T) {
	top := t.TempDir()
	first, second := filepath.Join(top, "eval"), filepath.Join(top, "eval", "heldout")
	if err := os.MkdirAll(second, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(first, "lib.sh"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	link := func(to, name string) {
		if err := os.Symlink(to, filepath.Join(second, name)); err != nil {
			t.Fatal(err)
		}
	}
	link("../lib.sh", "lib.sh")
	got, err := sharedFiles(second)
	if want := real(filepath.Join(first, "lib.sh")); err != nil || len(got) != 1 || got[0] != want {
		t.Errorf("got %q, %v, want %q", got, err, want)
	}
	link("../..", "outside")
	if got, err := sharedFiles(second); err == nil {
		t.Errorf("a link that leads out of the evaluation is accepted: %q", got)
	}
}
