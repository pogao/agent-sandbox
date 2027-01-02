package main

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
)

// output runs a command and returns what it printed and its exit status.
func output(t *testing.T, run func([]string) error, args ...string) (string, int) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	err = run(args)
	os.Stdout = old
	w.Close()
	out := <-done
	if err == nil {
		return out, 0
	}
	if code, ok := err.(exitCode); ok {
		return out, int(code)
	}
	return out + err.Error(), 2
}

const (
	broadPolicy  = "version: 0\nextends: [base]\nfilesystem:\n  write:\n    - ~/**\nnetwork:\n  allow:\n    - '*'\n    - '*.example.com'\n"
	narrowPolicy = "version: 0\nextends: [base]\nfilesystem: {write: ['${workspace}/**']}\nnetwork: {allow: ['*.example.com']}\n"
)

func TestLintCommand(t *testing.T) {
	s := newSandbox(t)
	broad, narrow := s.write(s.dirs.Tmp+"/broad.yaml", broadPolicy), s.write(s.dirs.Tmp+"/narrow.yaml", narrowPolicy)

	out, code := output(t, policyLint, "--workspace", s.dirs.Workspace, broad)
	if code != 1 {
		t.Errorf("broad policy: exit %d", code)
	}
	for _, want := range []string{"error    " + broad + ":5:7  filesystem.write ~/**  [broad-path]", ":8:7  network.allow *  [any-host]", ":9:7  network.allow *.example.com  [wildcard-host]", ":8:7  network.allow *  [exposure]", "2 errors, 2 warnings"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if out, code := output(t, policyLint, narrow, "--workspace", s.dirs.Workspace); code != 0 || !strings.Contains(out, "0 errors, 1 warnings") {
		t.Errorf("a policy with warnings only: exit %d\n%s", code, out)
	}

	overlay := s.write(s.dirs.Tmp+"/once.yaml", "version: 0\nfilesystem: {write: [~/go/bin/**]}\n")
	if out, _ := output(t, policyLint, "--overlay", overlay, narrow, "--workspace", s.dirs.Workspace); !strings.Contains(out, overlay+":2:22  filesystem.write ~/go/bin/**  [runs-later]") {
		t.Errorf("a grant for one run is not checked:\n%s", out)
	}

	out, code = output(t, policyLint, "--json", "--workspace", s.dirs.Workspace, broad)
	var got struct {
		Errors, Warnings, Rules int
		RulesOutsidePresets     int `json:"rules_outside_presets"`
		Findings                []struct{ Severity, Check, Rule, Origin, Message string }
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v in:\n%s", err, out)
	}
	if code != 1 || got.Errors != 2 || got.Warnings != 2 || got.RulesOutsidePresets != 3 || got.Rules <= 3 {
		t.Errorf("exit %d, %+v", code, got)
	}
	if f := got.Findings[0]; f.Severity != "error" || f.Check != "broad-path" || f.Rule != "filesystem.write ~/**" || f.Origin != broad+":5:7" || f.Message == "" {
		t.Errorf("%+v", f)
	}
}

func TestInvariantsCommand(t *testing.T) {
	s := newSandbox(t)
	broad, narrow := s.write(s.dirs.Tmp+"/broad.yaml", broadPolicy), s.write(s.dirs.Tmp+"/narrow.yaml", narrowPolicy)
	extra := s.write(s.dirs.Tmp+"/extra.yaml", "version: 0\nallow: [fs.write ~/notes]\n")

	if out, code := output(t, policyCheck, "--policy", narrow, "--invariants", "builtin", "--workspace", s.dirs.Workspace); code != 0 || !strings.Contains(out, "hold") {
		t.Errorf("exit %d: %s", code, out)
	}
	out, code := output(t, policyCheck, "--policy", broad, "--invariants", "builtin", "--workspace", s.dirs.Workspace)
	if code != 1 || !strings.Contains(out, "connect to a host that is not listed: net.connect asbx-canary.com:443\n    allowed by network.allow * at "+broad+":8:7") {
		t.Errorf("exit %d: %s", code, out)
	}
	out, code = output(t, policyCheck, "--policy", narrow, "--invariants", extra, "--workspace", s.dirs.Workspace)
	if code != 1 || !strings.Contains(out, extra+":2:9: fs.write") || !strings.Contains(out, "must be allowed, but no rule covers it") {
		t.Errorf("exit %d: %s", code, out)
	}

	out, code = output(t, policyCheck, "--policy", broad, "--invariants", "builtin", "--json", "--workspace", s.dirs.Workspace)
	var got struct {
		Checked, Violated, Rules int
		Violations               []struct{ Name, Kind, Target, Want, Rule, Origin string }
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v in:\n%s", err, out)
	}
	if code != 1 || got.Checked < 50 || got.Violated != 2 || len(got.Violations) != 2 || got.Rules == 0 {
		t.Errorf("exit %d, %+v", code, got)
	}
	if v := got.Violations[0]; v.Kind != "net.connect" || v.Want != "deny" || v.Rule != "network.allow *" || v.Origin != broad+":8:7" {
		t.Errorf("%+v", v)
	}
}
