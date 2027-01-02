package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
	return s, codexPolicy(s, extends), nil
}

// codexPolicy loads a policy in the directories of s, as a run would: after
// what the earlier ones left there.
func codexPolicy(s sandbox, extends string) *policy.Policy {
	s.t.Helper()
	return s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: ["+extends+"]\n"))
}

func codexEnv(p *policy.Policy) map[string]string {
	env := map[string]string{}
	for _, v := range p.EnvSet {
		env[v.Name] = v.Value
	}
	return env
}

// madeUpToken is shaped like the tokens of Codex's sign-in, with claims that
// name an account and a user. Its signature is made up.
func madeUpToken(account, user string) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	return enc(map[string]string{"alg": "none"}) + "." + enc(map[string]any{
		"sub": user, "https://api.openai.com/auth": map[string]string{"chatgpt_account_id": account, "chatgpt_user_id": user},
	}) + ".bWFkZS11cA"
}

func codexLoginText(account, user, refresh string) string {
	return `{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{"id_token":"` + madeUpToken(account, user) + `","access_token":"` +
		madeUpToken(account, user) + `","refresh_token":"` + refresh + `","account_id":"` + account + `"}}`
}

func fakeCodexLogin(s sandbox, account string) string {
	return s.write(s.dirs.CodexLogin()+"/auth.json", codexLoginText(account, "user-"+account, "made-up"))
}

// asbx writes Codex's settings into a throwaway home, replacing whatever is
// there without following a link, and links no sign-in without the flag.
func TestCodexSettings(t *testing.T) {
	s, p, _ := codexRun(t, "default, agent/codex")
	env := codexEnv(p)
	home := env["CODEX_HOME"]
	if home != p.Dirs.State()+"/codex" {
		t.Fatalf("CODEX_HOME = %q", home)
	}
	outside := s.write(s.dirs.Tmp+"/outside.toml", "mine\n")
	s.must(os.MkdirAll(home, 0o700))
	s.must(os.Symlink(outside, home+"/config.toml"))
	notes, _, err := setUpCodex(p, env, false)
	if err != nil || len(notes) != 0 {
		t.Fatalf("notes %q, %v", notes, err)
	}
	data, err := os.ReadFile(home + "/config.toml")
	s.must(err)
	for _, want := range []string{`sandbox_mode = "danger-full-access"`, `approval_policy = "on-request"`, "check_for_update_on_startup = false", `web_search = "disabled"`,
		"[history]\npersistence = \"none\"", "[analytics]\nenabled = false", `metrics_exporter = "none"`, "statsig_gates = false",
		`[projects."` + s.dirs.Workspace + `"]` + "\ntrust_level = \"untrusted\""} {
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
	notes, _, err := setUpCodex(p, env, true)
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
	s, _, _ := codexRun(t, "default")
	login := fakeCodexLogin(s, "acct-1")
	p := codexPolicy(s, "default, agent/codex, login/codex")
	env := codexEnv(p)
	for _, kind := range []event.Kind{event.FSRead, event.FSWrite} {
		if d := policy.Decide(p, event.Event{Kind: kind, Target: login}); d.Allow || !policy.IsCodexLogin(d) {
			t.Errorf("before the run starts, %s of the sign-in: %+v", kind, d)
		}
	}
	notes, _, err := setUpCodex(p, env, true)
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
	// The copy in the throwaway home stays closed.
	if allows(p, event.FSRead, "", s.dirs.Home+"/"+policy.CodexLogin+"/auth.json") {
		t.Error("the run may read a copy of the sign-in in the throwaway home")
	}

	p = codexPolicy(s, "default, agent/codex, login/codex")
	env = codexEnv(p)
	os.Remove(env["CODEX_HOME"] + "/auth.json")
	notes, after, err := setUpCodex(p, env, false)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "is kept from this run: it passes only with --allow-paid-models") {
		t.Fatalf("without the flag: notes %q, %v", notes, err)
	}
	if _, err := os.Lstat(env["CODEX_HOME"] + "/auth.json"); !os.IsNotExist(err) {
		t.Errorf("without the flag, a link: %v", err)
	}
	for _, kind := range []event.Kind{event.FSRead, event.FSWrite} {
		if d := policy.Decide(p, event.Event{Kind: kind, Target: login}); d.Allow || !policy.IsCodexLogin(d) {
			t.Errorf("without the flag, %s of the sign-in: %+v", kind, d)
		}
	}
	fakeCodexLogin(s, "acct-2")
	if got := after(); got != "" {
		t.Errorf("without the flag, a line after the run: %q", got)
	}

	// With the flag but no sign-in yet, the run is told how to make one.
	s, p, _ = codexRun(t, "default, agent/codex, login/codex")
	notes, _, err = setUpCodex(p, codexEnv(p), true)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], `sign in once, outside the sandbox: CODEX_HOME="$HOME/Library/Application Support/asbx/codex" codex login`) {
		t.Errorf("no sign-in: notes %q, %v", notes, err)
	}
}

// A policy that does not name the kept sign-in gets no line and no change.
func TestCodexLoginLeavesOtherPoliciesAlone(t *testing.T) {
	s, p, _ := codexRun(t, "default, agent/codex")
	fakeCodexLogin(s, "acct-1")
	floor := len(p.Floor)
	if notes, _, err := setUpCodex(p, codexEnv(p), true); err != nil || len(notes) != 0 || len(p.Floor) != floor {
		t.Errorf("notes %q, %v, floor %d -> %d", notes, err, floor, len(p.Floor))
	}
}

func TestCodexAccount(t *testing.T) {
	s := newSandbox(t)
	one := s.write(s.dirs.Tmp+"/one.json", codexLoginText("acct-1", "user-1", "first"))
	same := s.write(s.dirs.Tmp+"/same.json", codexLoginText("acct-1", "user-1", "renewed"))
	a, err := codexAccount(one)
	s.must(err)
	if b, _ := codexAccount(same); b != a {
		t.Error("a renewed sign-in of the same account counts as another")
	}
	for name, text := range map[string]string{
		"account":      codexLoginText("acct-2", "user-2", "first"),
		"user":         codexLoginText("acct-1", "user-2", "first"),
		"forged field": strings.Replace(codexLoginText("acct-2", "user-2", "first"), `"account_id":"acct-2"`, `"account_id":"acct-1"`, 1),
		"not tokens":   `{"auth_mode":"chatgpt","tokens":{"id_token":"x","access_token":"y","account_id":"acct-1"}}`,
	} {
		if c, _ := codexAccount(s.write(s.dirs.Tmp+"/other.json", text)); c == a || strings.Contains(c, "acct") {
			t.Errorf("%s: %q", name, c)
		}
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

// After a run that may replace the sign-in, asbx says when it changed, and
// tells the owner to sign in again only where that is safe.
func TestCodexWatch(t *testing.T) {
	for _, c := range []struct {
		name        string
		before, run func(s sandbox)
		want        string
		noSignIn    bool
	}{
		{name: "renewed", run: func(s sandbox) {
			s.write(s.dirs.CodexLogin()+"/auth.json", codexLoginText("acct-1", "user-acct-1", "renewed"))
		}},
		{name: "another account", run: func(s sandbox) { fakeCodexLogin(s, "acct-2") }, want: "names another account or user than before the run"},
		{name: "the old account id, other tokens", run: func(s sandbox) {
			s.write(s.dirs.CodexLogin()+"/auth.json", strings.Replace(codexLoginText("acct-2", "user-2", "x"), `"account_id":"acct-2"`, `"account_id":"acct-1"`, 1))
		}, want: "names another account or user than before the run"},
		{name: "removed", run: func(s sandbox) { os.Remove(s.dirs.CodexLogin() + "/auth.json") }, want: "the run removed the sign-in"},
		{name: "a link", run: func(s sandbox) {
			os.Remove(s.dirs.CodexLogin() + "/auth.json")
			os.Symlink(s.write(s.dirs.Workspace+"/x.json", codexLoginText("acct-1", "user-acct-1", "x")), s.dirs.CodexLogin()+"/auth.json")
		}, want: "auth.json is a link; look at it and remove it, outside the sandbox, before you sign in again", noSignIn: true},
		{name: "a link for the lock", run: func(s sandbox) {
			os.Symlink(s.dirs.Workspace+"/lock", s.dirs.CodexLogin()+"/auth.json.lock")
		}, want: "auth.json.lock is a link", noSignIn: true},
		{name: "a directory for a temporary file", run: func(s sandbox) { os.Mkdir(s.dirs.CodexLogin()+"/.auth-x", 0o755) }, want: ".auth-x is not a regular file", noSignIn: true},
		{name: "put there", before: func(s sandbox) { os.Remove(s.dirs.CodexLogin() + "/auth.json") }, run: func(s sandbox) { fakeCodexLogin(s, "acct-2") }, want: "the run put a sign-in"},
		{name: "none", before: func(s sandbox) { os.Remove(s.dirs.CodexLogin() + "/auth.json") }, run: func(sandbox) {}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, p, _ := codexRun(t, "default, agent/codex, login/codex")
			fakeCodexLogin(s, "acct-1")
			if c.before != nil {
				c.before(s)
			}
			after := codexWatch(p)
			c.run(s)
			got := after()
			if c.want == "" && got != "" || c.want != "" && (!strings.Contains(got, c.want) || !strings.HasPrefix(got, "asbx: WARNING: ")) {
				t.Errorf("got %q, want %q", got, c.want)
			}
			if c.noSignIn && strings.Contains(got, "codex login\n") {
				t.Errorf("tells the owner to sign in through what the run left: %q", got)
			}
			if strings.Contains(got, "acct") || strings.Contains(got, s.dirs.RealHome) {
				t.Errorf("names the account or the home: %q", got)
			}
		})
	}
}

// A wide rule does not open the kept sign-in, even with the flag: only one
// that names it does.
func TestCodexLoginOpensOnlyToARuleThatNamesIt(t *testing.T) {
	s, _, _ := codexRun(t, "default")
	fakeCodexLogin(s, "acct-1")
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [default, agent/codex]\nfilesystem: {write: ['${realhome}/Library/Application Support/**']}\n"))
	notes, _, err := setUpCodex(p, codexEnv(p), true)
	if err != nil || len(notes) != 0 {
		t.Errorf("notes %q, %v", notes, err)
	}
	if allows(p, event.FSRead, "", s.dirs.CodexLogin()+"/auth.json") || allows(p, event.FSWrite, "", s.dirs.CodexLogin()+"/auth.json") {
		t.Error("the run may reach the sign-in")
	}
	if !allows(p, event.FSWrite, "", s.dirs.RealHome+"/Library/Application Support/other/x") {
		t.Error("the rest of the wide rule is closed")
	}

	// Beside login/codex, the wide rule still opens nothing there but what
	// login/codex names.
	p = s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [default, agent/codex, login/codex]\nfilesystem: {write: ['${realhome}/Library/Application Support/**']}\n"))
	if notes, _, err := setUpCodex(p, codexEnv(p), true); err != nil || len(notes) != 1 || !strings.Contains(notes[0], "the run has the sign-in") {
		t.Fatalf("notes %q, %v", notes, err)
	}
	if !allows(p, event.FSWrite, "", s.dirs.CodexLogin()+"/auth.json") {
		t.Error("login/codex does not open the sign-in")
	}
	for _, name := range []string{"config.toml", "sessions/x.jsonl", "auth.json.bak"} {
		if allows(p, event.FSRead, "", s.dirs.CodexLogin()+"/"+name) || allows(p, event.FSWrite, "", s.dirs.CodexLogin()+"/"+name) {
			t.Errorf("the wide rule opens %s", name)
		}
	}
}

// Whatever an earlier run left under a name that login/codex lets it write,
// or on the way to the kept directory, no rule of a later run follows it
// there, with or without the flag, and that run does not get the sign-in.
func TestCodexLoginIgnoresWhatAnEarlierRunLeft(t *testing.T) {
	type plant struct {
		name   string
		leave  func(s sandbox, target string)
		reason string
	}
	link := func(name string) func(s sandbox, target string) {
		return func(s sandbox, target string) {
			os.Remove(s.dirs.CodexLogin() + "/" + name)
			s.must(os.Symlink(target, s.dirs.CodexLogin()+"/"+name))
		}
	}
	var plants []plant
	for _, name := range []string{"auth.json", "auth.json.lock", ".auth-Ab12Cd"} {
		plants = append(plants,
			plant{name + " link", link(name), name + " is a link"},
			plant{name + " directory", func(s sandbox, _ string) {
				os.Remove(s.dirs.CodexLogin() + "/" + name)
				s.must(os.Mkdir(s.dirs.CodexLogin()+"/"+name, 0o755))
			}, name + " is not a regular file"},
			plant{name + " fifo", func(s sandbox, _ string) {
				os.Remove(s.dirs.CodexLogin() + "/" + name)
				s.must(syscall.Mkfifo(s.dirs.CodexLogin()+"/"+name, 0o600))
			}, name + " is not a regular file"},
		)
	}
	plants = append(plants,
		plant{"hard link", func(s sandbox, target string) { s.must(os.Link(s.dirs.CodexLogin()+"/auth.json", target+".second")) }, "auth.json has other names"},
		plant{"the kept directory a link", func(s sandbox, target string) {
			dir := s.dirs.CodexLogin()
			s.must(os.Rename(dir, dir+".moved"))
			s.must(os.MkdirAll(filepath.Dir(target)+"/codex", 0o755))
			s.must(os.Symlink(filepath.Dir(target)+"/codex", dir))
		}, "asbx/codex is a link"},
		plant{"the directory above it a link", func(s sandbox, target string) {
			dir := filepath.Dir(s.dirs.CodexLogin())
			s.must(os.Rename(dir, dir+".moved"))
			s.must(os.MkdirAll(filepath.Dir(target)+"/codex", 0o755))
			s.must(os.Symlink(filepath.Dir(target), dir))
		}, "Application Support/asbx is a link"},
	)
	for _, c := range plants {
		t.Run(c.name, func(t *testing.T) {
			s, _, _ := codexRun(t, "default")
			fakeCodexLogin(s, "acct-1")
			// Outside everything the policy lets a run write.
			target := s.write(s.dirs.RealHome+"/.claude/settings.json", "{}")
			c.leave(s, target)
			for _, open := range []bool{false, true} {
				p := codexPolicy(s, "default, agent/codex, login/codex")
				for _, r := range ruleList(p.Read, p.Write) {
					if !foldedWithin(r.Path.Dir(), s.dirs.CodexLogin()) && strings.Contains(r.Text, "asbx/codex") {
						t.Errorf("flag %v: %s follows a link to %s", open, r, r.Path)
					}
				}
				env := codexEnv(p)
				notes, _, err := setUpCodex(p, env, open)
				s.must(err)
				for _, name := range []string{"settings.json", "settings.json.second", "codex/auth.json", "codex/auth.json.lock", "codex/.auth-Ab12Cd"} {
					if d := policy.Decide(p, event.Event{Kind: event.FSWrite, Target: filepath.Dir(target) + "/" + name}); d.Allow {
						t.Errorf("flag %v: the run may write %s, by %s", open, name, d.Rule)
					}
				}
				if _, err := os.Lstat(env["CODEX_HOME"] + "/auth.json"); !os.IsNotExist(err) {
					t.Errorf("flag %v: the run got the sign-in: %v", open, err)
				}
				if len(notes) != 1 || !strings.Contains(notes[0], "is kept from this run, because") || !strings.Contains(notes[0], c.reason) ||
					!strings.Contains(notes[0], "look at it and remove it, outside the sandbox, before you sign in again") {
					t.Errorf("flag %v: notes %q, want %q", open, notes, c.reason)
				}
				if allows(p, event.FSRead, "", canon(s.dirs.CodexLogin()+"/auth.json")) { // as the kernel reports it
					t.Errorf("flag %v: the run may read the sign-in", open)
				}
			}
		})
	}
}

func ruleList(lists ...[]policy.Rule) []policy.Rule {
	var out []policy.Rule
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

// With a real home, ${state} stays between runs. A run that may write
// ${state}/codex/** can replace it by a link, but the next run's rules do not
// follow it.
func TestStateLinksAreNotFollowed(t *testing.T) {
	s := newSandbox(t)
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base, agent/codex]\n"))
	state := p.Dirs.State()
	if !allows(p, event.FSWrite, "", state+"/codex") {
		t.Fatal("the run may not replace ${state}/codex, so this test shows nothing")
	}
	target := s.dirs.Home + "/.claude"
	s.must(os.MkdirAll(target, 0o755))
	s.must(os.MkdirAll(state, 0o755))
	s.must(os.Symlink(target, state+"/codex"))
	p = s.load(s.dirs.Tmp + "/policy.yaml")
	if allows(p, event.FSWrite, "", target+"/settings.json") {
		t.Error("the next run may write where the link leads")
	}
	if len(p.HeldLinks) != 1 || p.HeldLinks[0] != state+"/codex" {
		t.Errorf("held links %q", p.HeldLinks)
	}
	if n := heldNotes(p); len(n) != 1 || !strings.Contains(n[0], "${state}/codex is a link") {
		t.Errorf("notes %q", n)
	}
}

// No policy key hands the kept sign-in, or a copy, to a run.
func TestCodexLoginCannotBeCopiedIn(t *testing.T) {
	s, _, _ := codexRun(t, "default")
	fakeCodexLogin(s, "acct-1")
	for _, entry := range []string{"~/" + policy.CodexLogin + "/auth.json", "~/" + policy.CodexLogin, "~/Library/Application Support/asbx", "~/Library/Application Support/asbx/other", "~/Library"} {
		doc, err := loadDocument(s.write(s.dirs.Tmp+"/copy.yaml", "version: 0\nextends: [default]\nhome: {copy_in: ['"+entry+"']}\n"))
		s.must(err)
		if _, err := resolve(doc, s.dirs); err == nil || !strings.Contains(err.Error(), "may not copy from ~/Library/Application Support/asbx, where asbx keeps the sign-in of Codex") {
			t.Errorf("%s: %v", entry, err)
		}
	}
	// A link in the home that leads there is caught when the copy is made.
	s.must(os.Symlink(s.dirs.CodexLogin()+"/auth.json", s.dirs.RealHome+"/innocent.json"))
	p := s.load(s.write(s.dirs.Tmp+"/copy.yaml", "version: 0\nextends: [default]\nhome: {copy_in: ['~/innocent.json']}\n"))
	if err := fillHome(p, s.dirs.Home, s.dirs.RealHome); err == nil || !strings.Contains(err.Error(), "sensitive list") {
		t.Errorf("copy through a link: %v", err)
	}
	if _, err := os.Lstat(s.dirs.Home + "/innocent.json"); !os.IsNotExist(err) {
		t.Errorf("the copy was made: %v", err)
	}
}

// explain says what a run does with the kept sign-in: closed without the flag,
// and with it open only to a rule that names it.
func TestExplainCodexLogin(t *testing.T) {
	s := newSandbox(t)
	t.Setenv("HOME", s.dirs.Home)
	t.Setenv("TMPDIR", s.dirs.Tmp)
	kept := "${realhome}/" + policy.CodexLogin + "/auth.json"
	for _, c := range []struct {
		policy string
		want   []string
	}{
		{"extends: [base]\nfilesystem: {read: ['${realhome}/**']}\n", []string{"deny  fs.read " + kept, "closed in observe and in every run without --allow-paid-models",
			"does not allow this either: only a rule that names ${realhome}/Library/Application Support/asbx/codex opens it"}},
		{"extends: [base, login/codex]\n", []string{"deny  fs.read " + kept, "A run given --allow-paid-models allows this: filesystem.write " + kept, "written at preset:login/codex"}},
	} {
		file := s.write(s.dirs.Home+"/p.yaml", "version: 0\n"+c.policy)
		out, code := output(t, policyExplain, "--policy", file, "--workspace", s.dirs.Workspace, "fs.read", kept)
		for _, want := range c.want {
			if code != 1 || !strings.Contains(out, want) {
				t.Errorf("%s: exit %d, want 1 and %q in\n%s", c.policy, code, want, out)
			}
		}
	}
}

// show and describe say that a rule for the kept sign-in applies only in a run
// given --allow-paid-models.
func TestShowAndDescribeCodexLogin(t *testing.T) {
	s := newSandbox(t)
	t.Setenv("HOME", s.dirs.Home)
	t.Setenv("TMPDIR", s.dirs.Tmp)
	file := s.write(s.dirs.Home+"/p.yaml", "version: 0\nextends: [base, login/codex]\n")
	out, _ := output(t, policyShow, "--policy", file, "--workspace", s.dirs.Workspace, "--resolved")
	for _, want := range []string{"codex/auth.json", "(only in a run given --allow-paid-models)",
		"and the sign-in that asbx keeps for Codex, ${realhome}/Library/Application Support/asbx/codex, which only a run given --allow-paid-models opens, to the rules that name it"} {
		if !strings.Contains(out, want) {
			t.Errorf("show lacks %q:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "(only in a run given --allow-paid-models)"); n != 3 {
		t.Errorf("%d rules marked, want the 3 of login/codex:\n%s", n, out)
	}
	out, _ = output(t, policyDescribe, "--policy", file)
	if !strings.Contains(out, "Only when the owner started this run with --allow-paid-models: the sign-in of Codex in ${realhome}/Library/Application Support/asbx/codex. Otherwise they are blocked or empty.") {
		t.Errorf("describe:\n%s", out)
	}
}

// A link left after asbx read the policy, by a run beside this one, is caught
// when the run starts.
func TestCodexLoginLinkLeftAfterThePolicyWasRead(t *testing.T) {
	for name, leave := range map[string]func(s sandbox, elsewhere string){
		"the kept directory": func(s sandbox, elsewhere string) {
			s.must(os.Rename(s.dirs.CodexLogin(), s.dirs.CodexLogin()+".moved"))
			s.must(os.Symlink(elsewhere, s.dirs.CodexLogin()))
		},
		"the sign-in": func(s sandbox, elsewhere string) {
			s.must(os.Remove(s.dirs.CodexLogin() + "/auth.json"))
			s.must(os.Symlink(elsewhere+"/auth.json", s.dirs.CodexLogin()+"/auth.json"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := codexRun(t, "default")
			fakeCodexLogin(s, "acct-1")
			p := codexPolicy(s, "default, agent/codex, login/codex")
			elsewhere := s.dirs.RealHome + "/.claude"
			s.write(elsewhere+"/auth.json", "{}")
			leave(s, elsewhere)
			env := codexEnv(p)
			notes, _, err := setUpCodex(p, env, true)
			if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "is a link, which an earlier run may have left there") {
				t.Errorf("notes %q, %v", notes, err)
			}
			if _, err := os.Lstat(env["CODEX_HOME"] + "/auth.json"); !os.IsNotExist(err) {
				t.Errorf("the run got the sign-in: %v", err)
			}
		})
	}
}
