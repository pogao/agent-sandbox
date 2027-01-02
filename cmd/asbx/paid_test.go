package main

import (
	"bytes"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The line a run given --allow-paid-models starts with names the rules that
// reach a paid model host, and nothing else.
func TestPaidStart(t *testing.T) {
	s := newSandbox(t)
	start := func(text string) string {
		return paidStart(s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base]\n"+text)))
	}
	none := "asbx: --allow-paid-models: paid model hosts are open to this run where the policy allows them, and it allows none\n"
	for text, want := range map[string]string{
		"": none,
		"network: {allow: [github.com, 'localhost:*']}\n":                    none,
		"network: {allow: [api.anthropic.com], deny: [api.anthropic.com]}\n": none,
		"network: {allow: ['api.anthropic.com:8443']}\n":                     "api.anthropic.com:8443",
		"network: {allow: [github.com, api.anthropic.com]}\n":                "api.anthropic.com",
		"network: {allow: ['*.openai.com', example.com]}\n":                  "*.openai.com",
		"network: {allow: ['*']}\n":                                          "*",
		"network: {allow: ['*.com']}\n":                                      "*.com",
		"network: {allow: ['*.github.com']}\n":                               none,
	} {
		got := start(text)
		if want != none {
			want = "asbx: --allow-paid-models: paid model hosts are open to this run where the policy allows them: " + want + "\n"
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", text, got, want)
		}
	}
	s.write(s.dirs.Tmp+"/login.yaml", "version: 0\nextends: [base, agent/claude, login/claude]\n")
	if got := paidStart(s.load(s.dirs.Tmp + "/login.yaml")); !strings.HasSuffix(got, "allows them: api.anthropic.com\n") {
		t.Errorf("login/claude: %q", got)
	}
}

// env.credentials passes a variable from asbx's own environment only with the
// flag, and what the run says names it without its value.
func TestCredentialEnv(t *testing.T) {
	s := newSandbox(t)
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base]\nenv: {credentials: [CLAUDE_CODE_OAUTH_TOKEN, OPENAI_API_KEY]}\n"))
	const marker = "asbx-test-marker-not-a-credential"
	lookup := func(name string) (string, bool) {
		if name == "CLAUDE_CODE_OAUTH_TOKEN" {
			return marker, true
		}
		return "", false
	}

	// Without the flag: removed, even if something put it in, and one line says so.
	env := map[string]string{"CLAUDE_CODE_OAUTH_TOKEN": marker, "PATH": "/usr/bin"}
	line := credentialEnv(p, env, false, lookup)
	if _, ok := env["CLAUDE_CODE_OAUTH_TOKEN"]; ok || len(env) != 1 {
		t.Errorf("without the flag, the run gets %v", slices.Sorted(maps.Keys(env)))
	}
	if line != "asbx: env.credentials names CLAUDE_CODE_OAUTH_TOKEN, OPENAI_API_KEY, which this run does not get: credentials pass only with --allow-paid-models\n" {
		t.Errorf("without the flag: %q", line)
	}

	// With it: from asbx's environment, and a name it does not set is left out.
	env = map[string]string{"PATH": "/usr/bin"}
	line = credentialEnv(p, env, true, lookup)
	if env["CLAUDE_CODE_OAUTH_TOKEN"] != marker || len(env) != 2 {
		t.Errorf("with the flag, the run gets %v", env)
	}
	want := "asbx: the run gets the credentials CLAUDE_CODE_OAUTH_TOKEN from env.credentials\n" +
		"asbx: env.credentials names OPENAI_API_KEY, which asbx's environment does not set, so the run does not get it\n"
	if line != want || strings.Contains(line, marker) {
		t.Errorf("with the flag: %q", line)
	}

	none := s.load(s.write(s.dirs.Tmp+"/none.yaml", "version: 0\nextends: [base]\n"))
	if line := credentialEnv(none, map[string]string{}, true, lookup); line != "" {
		t.Errorf("a policy without env.credentials: %q", line)
	}
}

// No policy text switches the flag on: there is no key for it in any section,
// so the strict parser refuses every spelling.
func TestNoPolicyTextOpensPaidHosts(t *testing.T) {
	s := newSandbox(t)
	for _, text := range []string{
		"allow_paid_models: true\n",
		"allow-paid-models: true\n",
		"paid_models: allow\n",
		"network: {allow_paid_models: true}\n",
		"network: {paid: [api.anthropic.com]}\n",
		"env: {allow_paid_models: true}\n",
		"packages: {allow_paid_models: true}\n",
		"home: {allow_paid_models: true}\n",
		"exec: {allow_paid_models: true}\n",
		"filesystem: {allow_paid_models: true}\n",
		"platform: {macos: {allow_paid_models: true}}\n",
	} {
		file := s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base]\n"+text)
		if _, err := loadDocument(file); err == nil || !strings.Contains(err.Error(), "unknown key") {
			t.Errorf("%s: %v", text, err)
		}
	}
}

// Only the flag opens paid hosts: the proxy's switch is set in one place,
// from the one field that the flag sets, and no code assigns that field.
func TestOnlyTheFlagOpensPaidHosts(t *testing.T) {
	root := filepath.Join("..", "..")
	counts := map[string]int{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && skipDir(d.Name()) {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for _, needle := range []string{"AllowPaid:", "AllowPaid =", "paidOpen =", "&s.paidOpen", "paidOpen:"} {
			if n := bytes.Count(data, []byte(needle)); n > 0 {
				counts[rel+" "+needle] += n
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{
		"cmd/asbx/run.go AllowPaid:":  1,
		"cmd/asbx/run.go &s.paidOpen": 1,
	}
	if !maps.Equal(counts, want) {
		t.Errorf("places that set the switch: %v, want %v", counts, want)
	}
	run, err := os.ReadFile("run.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`fs.BoolVar(&s.paidOpen, "allow-paid-models", false, "")`, "AllowPaid: s.paidOpen}"} {
		if !bytes.Contains(run, []byte(want)) {
			t.Errorf("run.go lacks %s", want)
		}
	}
}

// PLAN.md §12.1: the project's own tests and evaluation never give
// --allow-paid-models against a real provider. The evaluation, its scripts,
// the Makefile, and CI never name it at all; the places that may are listed
// here, and each of its tests runs against a stand-in on this machine.
func TestNothingPassesAllowPaidModels(t *testing.T) {
	root := filepath.Join("..", "..")
	may := []string{
		"README.md", "docs/", "presets/", // what people read
		"cmd/asbx/", "internal/netproxy/", "internal/accesslog/", "internal/lint/", "internal/policy/", // the code that takes it
		"internal/conformance/run_test.go", // against a stand-in on loopback, with a made-up credential
	}
	var found []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && skipDir(d.Name()) {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.IndexByte(data, 0) >= 0 { // a program built here
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if bytes.Contains(data, []byte("allow-paid-models")) && !slices.ContainsFunc(may, func(p string) bool {
			return rel == p || strings.HasSuffix(p, "/") && strings.HasPrefix(rel, p)
		}) {
			found = append(found, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Errorf("--allow-paid-models in %v; the evaluation, scripts, the Makefile, and CI never pass it", found)
	}
	// The ones that must never have it are really looked at.
	for _, p := range []string{"Makefile", "eval", "internal/eval", "cmd/asbx-eval", "internal/agents"} {
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// skipDir leaves out what the repository does not hold: git's own files, the
// runs' output, built programs, and worktrees.
func skipDir(name string) bool {
	return name == ".git" || name == "runs" || name == "bin" || name == ".claude" || name == "node_modules"
}
