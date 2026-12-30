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
		if err := checkPolicy(Job{Policy: file}, d); (err == nil) != ok {
			t.Errorf("%s: err = %v, want accepted = %v", rule, err, ok)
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
