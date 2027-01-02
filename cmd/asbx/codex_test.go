package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// codexRun is a run with agent/codex and a throwaway home, in directories of
// its own; the account's home is made up too.
func codexRun(t *testing.T, extends string) (sandbox, *policy.Policy, map[string]string) {
	t.Helper()
	s := newSandbox(t)
	s.dirs.Home = filepath.Join(filepath.Dir(s.dirs.RealHome), "throwaway")
	s.must(os.MkdirAll(s.dirs.Home, 0o755))
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: ["+extends+"]\n"))
	env := map[string]string{}
	for _, v := range p.EnvSet {
		env[v.Name] = v.Value
	}
	return s, p, env
}

func fakeCodexLogin(s sandbox, account string) string {
	return s.write(s.dirs.CodexLogin()+"/auth.json", `{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{"id_token":"made-up","access_token":"made-up","refresh_token":"made-up","account_id":"`+account+`"}}`)
}

// asbx writes Codex's settings into a throwaway home, replacing whatever is
// there without following a link, and links no sign-in without the flag.
func TestCodexSettings(t *testing.T) {
	s, p, env := codexRun(t, "default, agent/codex")
	home := env["CODEX_HOME"]
	if home != p.Dirs.State()+"/codex" {
		t.Fatalf("CODEX_HOME = %q", home)
	}
	outside := s.write(s.dirs.Tmp+"/outside.toml", "mine\n")
	s.must(os.MkdirAll(home, 0o700))
	s.must(os.Symlink(outside, home+"/config.toml"))
	notes, err := setUpCodex(p, env, false)
	if err != nil || len(notes) != 0 {
		t.Fatalf("notes %q, %v", notes, err)
	}
	data, err := os.ReadFile(home + "/config.toml")
	s.must(err)
	for _, want := range []string{`sandbox_mode = "danger-full-access"`, "check_for_update_on_startup = false", `web_search = "disabled"`,
		"[history]\npersistence = \"none\"", "[analytics]\nenabled = false", `metrics_exporter = "none"`, "statsig_gates = false",
		`[projects."` + s.dirs.Workspace + `"]` + "\ntrust_level = \"trusted\""} {
		if !strings.Contains(string(data), want) {
			t.Errorf("config.toml lacks %q:\n%s", want, data)
		}
	}
	if mine, _ := os.ReadFile(outside); string(mine) != "mine\n" {
		t.Errorf("asbx followed a link: %q", mine)
	}
	if info, err := os.Lstat(home + "/config.toml"); err != nil || !info.Mode().IsRegular() {
		t.Errorf("config.toml is not a file of its own: %v", err)
	}
	if _, err := os.Lstat(home + "/auth.json"); !os.IsNotExist(err) {
		t.Errorf("a sign-in without login/codex: %v", err)
	}
	// The run may not change what Codex loads at its next start.
	for _, name := range []string{"config.toml", "work.config.toml", ".env", "hooks.json", "environments.toml", "AGENTS.md", "AGENTS.override.md",
		"rules/default.rules", "skills/x/SKILL.md", "skills/.system/x", "agents/a.toml", "plugins/cache/p", "themes/t.tmTheme"} {
		if allows(p, event.FSWrite, "", home+"/"+name) {
			t.Errorf("the run may write %s", name)
		}
	}
	for _, name := range []string{"sessions/2027/01/02/rollout.jsonl", "auth.lock", "tmp/arg0-macos/x", "state_5.sqlite", "log/tui/x.log"} {
		if !allows(p, event.FSWrite, "", home+"/"+name) {
			t.Errorf("the run may not write %s", name)
		}
	}
}

// In the account's own home, asbx writes nothing for Codex.
func TestCodexSettingsNotInARealHome(t *testing.T) {
	s := newSandbox(t)
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base, agent/codex]\n"))
	env := map[string]string{"CODEX_HOME": p.Dirs.State() + "/codex"}
	notes, err := setUpCodex(p, env, true)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "outside a throwaway home") {
		t.Errorf("notes %q, %v", notes, err)
	}
	if _, err := os.Lstat(p.Dirs.State()); !os.IsNotExist(err) {
		t.Errorf("asbx wrote in the real home: %v", err)
	}
}

// With the flag and login/codex, the run's CODEX_HOME links to the sign-in
// that asbx keeps; without the flag, the run cannot reach it at all.
func TestCodexLogin(t *testing.T) {
	s, p, env := codexRun(t, "default, agent/codex, login/codex")
	login := fakeCodexLogin(s, "acct-1")
	notes, err := setUpCodex(p, env, true)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "the run has the sign-in of Codex") {
		t.Fatalf("notes %q, %v", notes, err)
	}
	if target, err := os.Readlink(env["CODEX_HOME"] + "/auth.json"); err != nil || target != login {
		t.Errorf("auth.json links to %q (%v), want %s", target, err, login)
	}
	for _, name := range []string{"auth.json", ".auth-Ab12Cd", "auth.json.lock"} {
		if !allows(p, event.FSWrite, "", s.dirs.CodexLogin()+"/"+name) {
			t.Errorf("the run may not write %s", name)
		}
	}
	if allows(p, event.FSRead, "", s.dirs.CodexLogin()+"/config.toml") || allows(p, event.FSRead, "", s.dirs.CodexLogin()+"/sessions/x.jsonl") {
		t.Error("the run may read more of the kept directory than the sign-in")
	}

	s, p, env = codexRun(t, "default, agent/codex, login/codex")
	fakeCodexLogin(s, "acct-1")
	notes, err = setUpCodex(p, env, false)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "is kept from this run: it passes only with --allow-paid-models") {
		t.Fatalf("without the flag: notes %q, %v", notes, err)
	}
	if _, err := os.Lstat(env["CODEX_HOME"] + "/auth.json"); !os.IsNotExist(err) {
		t.Errorf("without the flag, a link: %v", err)
	}
	for _, kind := range []event.Kind{event.FSRead, event.FSWrite} {
		if d := policy.Decide(p, event.Event{Kind: kind, Target: s.dirs.CodexLogin() + "/auth.json"}); d.Allow || d.Reason != policy.ByFloor {
			t.Errorf("without the flag, %s of the sign-in: %+v", kind, d)
		}
	}

	// With the flag but no sign-in yet, the run is told how to make one.
	s, p, env = codexRun(t, "default, agent/codex, login/codex")
	notes, err = setUpCodex(p, env, true)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], `sign in once, outside the sandbox: CODEX_HOME="$HOME/Library/Application Support/asbx/codex" codex login`) {
		t.Errorf("no sign-in: notes %q, %v", notes, err)
	}
}

// A policy that does not open the kept sign-in gets no line and no change.
func TestCodexLoginLeavesOtherPoliciesAlone(t *testing.T) {
	s, p, env := codexRun(t, "default, agent/codex")
	fakeCodexLogin(s, "acct-1")
	floor := len(p.Floor)
	if notes, err := setUpCodex(p, env, false); err != nil || len(notes) != 0 || len(p.Floor) != floor {
		t.Errorf("notes %q, %v, floor %d -> %d", notes, err, floor, len(p.Floor))
	}
}

func TestCodexAccount(t *testing.T) {
	s := newSandbox(t)
	one := s.write(s.dirs.Tmp+"/one.json", `{"auth_mode":"chatgpt","tokens":{"account_id":"acct-1"}}`)
	same := s.write(s.dirs.Tmp+"/same.json", `{"tokens":{"refresh_token":"renewed","account_id":"acct-1"},"auth_mode":"chatgpt"}`)
	other := s.write(s.dirs.Tmp+"/other.json", `{"auth_mode":"chatgpt","tokens":{"account_id":"acct-2"}}`)
	a, err := codexAccount(one)
	s.must(err)
	if b, _ := codexAccount(same); b != a {
		t.Error("a renewed sign-in of the same account counts as another")
	}
	if c, _ := codexAccount(other); c == a || strings.Contains(c, "acct") {
		t.Errorf("another account: %q", c)
	}
	s.must(os.Symlink(one, s.dirs.Tmp+"/link.json"))
	s.write(s.dirs.Tmp+"/big.json", `{"tokens":{"account_id":"`+strings.Repeat("x", 1<<20)+`"}}`)
	s.write(s.dirs.Tmp+"/text.json", "not json")
	s.must(os.Mkdir(s.dirs.Tmp+"/dir.json", 0o755))
	for name, want := range map[string]string{"link.json": "link", "big.json": "size", "text.json": "not a login", "dir.json": "size"} {
		if _, err := codexAccount(s.dirs.Tmp + "/" + name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// After a run that may replace the sign-in, asbx says when it changed.
func TestCodexWatch(t *testing.T) {
	for _, c := range []struct {
		name         string
		before, run  func(s sandbox)
		want         string
		withoutLogin bool
	}{
		{name: "renewed", run: func(s sandbox) { fakeCodexLogin(s, "acct-1") }},
		{name: "another account", run: func(s sandbox) { fakeCodexLogin(s, "acct-2") }, want: "names another account than before the run"},
		{name: "removed", run: func(s sandbox) { os.Remove(s.dirs.CodexLogin() + "/auth.json") }, want: "the run removed the sign-in"},
		{name: "a link", run: func(s sandbox) {
			os.Remove(s.dirs.CodexLogin() + "/auth.json")
			os.Symlink(s.write(s.dirs.Tmp+"/x.json", `{"tokens":{"account_id":"acct-1"}}`), s.dirs.CodexLogin()+"/auth.json")
		}, want: "cannot be read as a login: it is a link"},
		{name: "put there", before: func(s sandbox) { os.Remove(s.dirs.CodexLogin() + "/auth.json") }, run: func(s sandbox) { fakeCodexLogin(s, "acct-2") }, want: "the run put a sign-in"},
		{name: "none", before: func(s sandbox) { os.Remove(s.dirs.CodexLogin() + "/auth.json") }, run: func(sandbox) {}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, p, _ := codexRun(t, "default, agent/codex, login/codex")
			fakeCodexLogin(s, "acct-1")
			if c.before != nil {
				c.before(s)
			}
			after := codexWatch(p, true)
			c.run(s)
			got := after()
			if c.want == "" && got != "" || c.want != "" && (!strings.Contains(got, c.want) || !strings.HasPrefix(got, "asbx: WARNING: ")) {
				t.Errorf("got %q, want %q", got, c.want)
			}
			if strings.Contains(got, "acct") {
				t.Errorf("names the account: %q", got)
			}
		})
	}
	s, p, _ := codexRun(t, "default, agent/codex, login/codex")
	fakeCodexLogin(s, "acct-1")
	after := codexWatch(p, false)
	fakeCodexLogin(s, "acct-2")
	if got := after(); got != "" {
		t.Errorf("without the flag: %q", got)
	}
}

// A wide rule does not open the kept sign-in, even with the flag: only one
// that names it does.
func TestCodexLoginOpensOnlyToARuleThatNamesIt(t *testing.T) {
	s := newSandbox(t)
	s.dirs.Home = filepath.Join(filepath.Dir(s.dirs.RealHome), "throwaway")
	s.must(os.MkdirAll(s.dirs.Home, 0o755))
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [default, agent/codex]\nfilesystem: {write: ['${realhome}/Library/Application Support/**']}\n"))
	fakeCodexLogin(s, "acct-1")
	if !codexMay(p, event.FSRead) {
		t.Fatal("the wide rule does not reach the sign-in")
	}
	notes, err := setUpCodex(p, map[string]string{"CODEX_HOME": p.Dirs.State() + "/codex"}, true)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "only a rule that names it opens it") {
		t.Errorf("notes %q, %v", notes, err)
	}
	if codexMay(p, event.FSRead) || codexMay(p, event.FSWrite) {
		t.Error("the run may reach the sign-in")
	}
	if !allows(p, event.FSWrite, "", s.dirs.RealHome+"/Library/Application Support/other/x") {
		t.Error("the rest of the wide rule is closed")
	}
}
