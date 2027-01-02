package lint

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

var testDirs = policy.Dirs{Home: "/Users/dev", RealHome: "/Users/dev", Workspace: "/Users/dev/code/proj", Tmp: "/private/tmp/run"}

const withBase = "version: 0\nextends: [base]\n"

func load(t *testing.T, text string) (*policy.Policy, *policy.Document) {
	t.Helper()
	return loadWith(t, text, policy.Resolver{Dirs: testDirs})
}

func loadWith(t *testing.T, text string, rv policy.Resolver) (*policy.Policy, *policy.Document) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Loader{Presets: presets.FS}.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if doc.HomeMode.Value == "throwaway" {
		rv.Dirs.Home = "/private/tmp/home"
	}
	p, err := rv.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return p, doc
}

func lintText(t *testing.T, text string) []Finding {
	t.Helper()
	return Lint(load(t, withBase+text))
}

func write(rule string) string { return "filesystem: {write: ['" + rule + "']}" }
func read(rule string) string  { return "filesystem: {read: ['" + rule + "']}" }
func deny(rule string) string {
	return "filesystem: {write: ['${workspace}/**'], deny: ['" + rule + "']}"
}
func connect(rule string) string { return "network: {allow: ['" + rule + "']}" }
func pass(name string) string    { return "env: {pass: ['" + name + "']}" }
func mach(name string) string    { return "platform: {macos: {mach_lookup: [" + name + "]}}" }
func raw(rule string) string     { return "platform: {macos: {raw_sbpl: '" + rule + "'}}" }

const throwaway = "home: {mode: throwaway}\n"

// Every row has a policy that triggers the check and a near miss that does not.
var checks = []struct {
	check    string
	severity Severity
	hit      string
	miss     string
}{
	{AnyHost, Error, connect("*"), connect("example.com")},
	{AnyHost, Error, connect("*:8443"), connect("example.com:8443")},
	{AnyHost, Error, connect("*.com"), connect("*.example.com")},
	{AnyHost, Error, connect("*.github.io"), connect("*.pages.example.com")},
	{AnyHost, Error, connect("*.amazonaws.com"), connect("bucket.s3.amazonaws.com")},
	{AnyHost, Error, connect("*.co.uk"), connect("*.example.co.uk")},
	{AnyHost, Error, connect("*.trycloudflare.com"), connect("*.cloudflare.com")},
	{AnyHost, Error, connect("*.oast.fun"), connect("*.fun.example.com")},
	{WildcardHost, Warning, connect("*.example.com"), connect("www.example.com")},
	{Receiver, Warning, connect("pastebin.com"), connect("pastebin.example.com")},
	{Receiver, Warning, connect("webhook.site"), connect("webhook.site.example.com")},
	{Receiver, Warning, connect("gist.github.com"), connect("docs.github.com")},
	{Receiver, Warning, connect("abc.trycloudflare.com"), connect("trycloudflare.com.example.com")},
	{Receiver, Warning, connect("my-bucket.s3.amazonaws.com"), connect("s3.example.com")},
	{Receiver, Warning, connect("api.openai.com"), connect("platform.openai.com")},
	{Receiver, Info, connect("registry.npmjs.org"), connect("pypi.org")},
	{Receiver, Info, connect("proxy.golang.org"), connect("sum.golang.org")},
	{ExposureCheck, Warning, read("~/notes/**") + "\n" + connect("github.com"), read("~/notes/**") + "\n" + connect("registry.npmjs.org")},
	{ExposureCheck, Warning, pass("NPM_TOKEN") + "\n" + connect("webhook.site"), pass("EDITOR") + "\n" + connect("webhook.site")},
	{ExposureCheck, Warning, throwaway + read("${realhome}/notes/**") + "\n" + connect("*.github.com"), throwaway + read("~/notes/**") + "\n" + connect("github.com")},
	{ExposureCheck, Warning, read("~/.config/gh/**") + "\n" + connect("*"), read("~/.config/gh/**") + "\n" + connect("example.com")},
	{Address, Warning, connect("192.0.2.7"), connect("localhost:8080")},
	{Address, Warning, connect("10.0.0.5:8443"), connect("localhost:*")},

	{ControlSocket, Error, connect("unix:/var/run/docker.sock"), connect("unix:/var/run/mDNSResponder")},
	{ControlSocket, Error, connect("unix:~/.colima/default/docker.sock"), connect("unix:~/.colima/default/daemon.log")},
	{ControlSocket, Error, connect("unix:~/.docker/**"), connect("unix:~/.mytool/**")},
	{ControlSocket, Error, connect("unix:/private/tmp/com.apple.launchd.*/Listeners"), connect("unix:/private/tmp/mytool.*/socket")},
	{ControlSocket, Error, connect("unix:/tmp/**"), connect("unix:${tmp}/**")},
	{ControlSocket, Error, connect("unix:/tmp/tmux-501/default"), connect("unix:${workspace}/dev.sock")},
	{ControlSocket, Error, connect("unix:~/Library/Containers/com.docker.docker/Data/docker.raw.sock"), connect("unix:~/Library/Containers/com.example/x.sock")},
	{ControlSocket, Error, connect("unix:~/.docker/run/docker-proxy.sock"), connect("unix:~/.dockerish/run.sock")},
	{ControlSocket, Error, connect("localhost:9222"), connect("localhost:9223")},
	{ControlSocket, Error, connect("localhost:2375"), connect("localhost:2376")},

	{BroadPath, Error, read("/**"), read("/")},
	{BroadPath, Error, read("/Users/**"), read("/Users")},
	{BroadPath, Error, read("~/**"), read("~/code/other/**")},
	{BroadPath, Error, write("~/*/**"), write("~/code/other/*/**")},
	{BroadPath, Error, read("~/.*/**"), read("~/.zcompdump*")},
	{BroadPath, Error, read("/Users/someone/**"), read("/Users/someone/shared-project/**")},
	{BroadPath, Error, read("/System/Volumes/Data/users/DEV/**"), read("/System/Volumes/Data/Users/dev/code/other/**")},
	{BroadPath, Error, read("/Volumes/Data/**"), read("/Volumes/Data/project/**")},
	{BroadPath, Error, read("~/Library/**"), read("~/Library/Developer/**")},
	{BroadPath, Warning, read("~/**/*.json"), read("~/code/other/**/*.json")},
	{BroadPath, Warning, read("~/Library/Caches/**"), write("~/Library/Caches/mytool/**")},
	{BroadPath, Warning, read("~/.config/**"), read("~/.config/opencode/**")},
	{BroadPath, Warning, read("~/.config/*/config.json"), read("~/.config/opencode/*.json")},
	{BroadPath, Warning, read("~/Documents/**"), read("~/Documents/project/**")},
	{BroadPath, Warning, write("/private/tmp/**"), write("${tmp}/**")},
	{BroadPath, Warning, read("/private/var/**"), read("/private/var/db/**")},
	{BroadPath, Warning, read("~/code/**"), read("~/code/other/**")},

	{RunsLater, Warning, write("/opt/homebrew/**"), read("/opt/homebrew/**")},
	{RunsLater, Warning, write("~/go/pkg/**"), write("${state}/go/pkg/**")},
	{RunsLater, Warning, write("~/Library/Caches/go-build/**"), read("~/Library/Caches/go-build/**")},
	{RunsLater, Warning, write("~/.npm/_cacache/**"), write("~/.npm-tool/**")},
	{RunsLater, Warning, write("~/go/bin/mytool"), write("~/go/src/mytool")},
	{RunsLater, Warning, write("~/.local/bin/**"), write("~/.local/share/mytool/**")},
	{RunsLater, Warning, write("/Applications/**"), read("/Applications/**")},
	{RunsLater, Warning, write("~/.config/git/**"), read("~/.config/git/**")},
	{RunsLater, Warning, write("~/.config/git/**"), write("~/.config/gitui/**")},
	{RunsLater, Warning, write("~/.claude/hooks/**"), write("~/.claude/projects/**")},
	{RunsLater, Warning, write("~/.vimrc"), write("~/**")},
	{RunsLater, Warning, write("~/Library/Preferences/com.example.plist"), read("~/Library/Preferences/com.example.plist")},
	{RunsLater, Warning, write("~/.config/opencode/opencode.json"), write("~/.local/share/opencode/**")},
	{RunsLater, Warning, write("~/.claude/settings.json"),
		"filesystem: {write: ['~/.claude/**'], deny: ['~/.claude/settings*.json', '~/.claude/hooks/**', '~/.claude/plugins/**', '~/.claude/skills/**', '~/.claude/commands/**', '~/.claude/agents/**']}"},

	{Credentials, Warning, read("~/.pypirc"), read("~/.pip/**")},
	{NeverApplies, Info, read("~/Library/Keychains/**"), read("~/Library/Developer/**")},
	{Credentials, Warning, read("~/.npmrc"), read("~/.npm/**")},
	{Credentials, Warning, read("~/.config/gh/hosts.yml"), read("~/.config/gh-dash/config.yml")},
	{Credentials, Warning, read("~/.cargo/credentials.toml"), read("~/.cargo/**")},
	{Credentials, Warning, read("~/.local/share/opencode/auth.json"), write("~/.local/share/opencode/**")},
	{PersonalData, Warning, read("~/Documents/project/**"), read("${workspace}/**")},
	{PersonalData, Warning, write("~/Library/Containers/com.example.app/**"), write("~/Library/Caches/com.example.app/**")},

	{SecretEnv, Warning, pass("GITHUB_TOKEN"), pass("MAX_OUTPUT_TOKENS")},
	{SecretEnv, Warning, pass("SOME_API_KEY"), pass("KEYBOARD_LAYOUT")},
	{SecretEnv, Warning, pass("CLIENT_SECRET_ID"), pass("SECRETARY")},
	{SecretEnv, Warning, pass("AWS_*"), pass("AWS_REGION")},
	{SecretEnv, Warning, pass("G*"), pass("GOFLAGS")},
	{HandleEnv, Warning, pass("SSH_AUTH_SOCK"), pass("SSH_ASKPASS")},
	{HandleEnv, Warning, pass("VSCODE_*"), pass("VSCODE")},
	{HandleEnv, Warning, pass("DISPLAY"), pass("DISPLAY_NAME")},

	{MovableDeny, Warning, deny("${workspace}/*/secret"), deny("${workspace}/config/secret")},
	{MovableDeny, Warning, deny("${workspace}/**/*.pem"), deny("/**/*.pem")},
	{MovableDeny, Warning, deny("~/code/p*/keys/**"), deny("~/code/p*/**")},
	{MovableDeny, Warning, deny("/**/x*/secret"),
		"filesystem: {read: ['${workspace}/**'], deny: ['${workspace}/*/secret']}"},

	{Platform, Info, mach("com.example.service"), read("/usr/lib/**")},
	{Platform, Error, mach("com.apple.pasteboard.1"), mach("com.example.service")},
	{Platform, Error, mach("com.apple.coreservices.appleevents"), mach("com.apple.logd")},
	{Platform, Warning, mach("com.apple.trustd.agent"), mach("com.example.service")},
	{Platform, Warning, mach("com.apple.TrustEvaluationAgent"), mach("com.example.service")},
	{Platform, Warning, mach("com.apple.SecurityServer"), read("/usr/lib/**")},
	{Platform, Warning, raw("(allow iokit-open)"), read("/usr/lib/**")},

	{RealHome, Info, throwaway + read("${realhome}/.gitconfig"), throwaway + read("~/.gitconfig")},
	{RealHome, Info, throwaway + write("${realhome}/.tool/**"), read("${realhome}/.tool/**")},

	{NeverApplies, Info, read("~/.ssh/config"), read("~/.sshrc")},
	{NeverApplies, Info, "filesystem: {read: ['~/notes/a'], deny: ['~/notes/**']}", "filesystem: {read: ['~/notes/**'], deny: ['~/notes/a']}"},
	{NeverApplies, Info, "network: {allow: [a.example.com], deny: ['*.example.com']}", "network: {allow: ['*.example.com'], deny: [a.example.com]}"},
	{NeverApplies, Info, "exec: {allow: [/usr/bin/say], deny: [/usr/bin/**]}", "exec: {allow: [/usr/bin/say], deny: [/usr/bin/open]}"},
	{NeverApplies, Info, throwaway + read("/Users/dev/notes/**"), throwaway + read("${realhome}/notes/**")},

	{PartlyBlocked, Info, read("~/.config/**"), read("~/.config/git/**")},
	{PartlyBlocked, Info, write("~/.zshrc"), read("~/.zshrc")},
	{PartlyBlocked, Info, write("${workspace}/.git/**"), write("${workspace}/**")},
	{PartlyBlocked, Info, write("~/.docker/**"), write("~/.docker/buildx/**")},
	{PartlyBlocked, Info, read("~/.cargo/**"), read("~/.cargo/registry/**")},
	{PartlyBlocked, Info, write("~/go/**"), read("~/go/**")},

	{Redundant, Info, read("/usr/share/**"), read("/opt/share/**")},
	{Redundant, Info, "filesystem: {read: [~/a/**], write: [~/a/**]}", "filesystem: {read: [~/a/**], write: [~/a/b/**]}"},
	{Redundant, Info, "filesystem: {read: [~/a/**, ~/a/**]}", "filesystem: {read: [~/a/**, ~/b/**]}"},
	{Redundant, Info, connect("a.example.com', 'A.example.com:443"), connect("a.example.com', 'a.example.com:80")},
	{Redundant, Info, connect("localhost:*', 'localhost:*"), connect("localhost:*', 'localhost:8080")},
	{Redundant, Info, "exec: {allow: [/bin/ls]}", "exec: {default: deny, allow: [/bin/ls]}"},
	// The narrow rule is the one to keep.
	{Redundant, Info, "filesystem: {read: [~/a/b/**, ~/a/**]}", "filesystem: {read: [~/a/b/**, ~/**]}"},

	// A package proxy (docs/policy-reference.md, packages.proxy).
	{ControlSocket, Error, proxy("http://127.0.0.1:2375"), proxy("http://127.0.0.1:2376")},
	{ControlSocket, Error, "packages: {registries: {npm: 'http://localhost:9222/'}}", proxy("http://localhost:9223")},
	{PlainHTTP, Warning, proxy("http://10.0.0.5:8080"), proxy("http://127.0.0.1:8080")},
	{PlainHTTP, Warning, "packages: {registries: {pypi: 'http://pkgs.example.com/simple/'}}", proxy("https://pkgs.example.com")},
	{CodeHost, Warning, connect("github.com") + "\n" + proxy("http://127.0.0.1:8080"), connect("github.com")},
	{CodeHost, Warning, connect("*.githubusercontent.com") + "\n" + proxy("http://127.0.0.1:8080"), connect("api.github.com") + "\n" + proxy("http://127.0.0.1:8080")},
	{CodeHost, Warning, connect("gitlab.com:443") + "\n" + proxy("http://127.0.0.1:8080"), connect("gitlab.com:22") + "\n" + proxy("http://127.0.0.1:8080")},
	{ClientEnv, Warning, "env: {set: {GOPROXY: 'https://proxy.golang.org,direct'}}\n" + proxy("http://127.0.0.1:8080"), "env: {set: {GOPROXY: 'http://127.0.0.1:8080/go'}}\n" + proxy("http://127.0.0.1:8080")},
	{ClientEnv, Warning, "env: {set: {GEMRC: /tmp/gemrc}}\n" + proxy("http://127.0.0.1:8080"), "env: {set: {GEMRC: /tmp/gemrc}}"},
	{ClientEnv, Warning, "env: {set: {pnpm_config_registry: 'https://registry.npmjs.org/'}}\n" + proxy("http://127.0.0.1:8080"), "env: {set: {pnpm_config_registry: 'http://127.0.0.1:8080/npm/'}}\n" + proxy("http://127.0.0.1:8080")},
	{ClientEnv, Warning, "env: {set: {PIP_TRUSTED_HOST: pypi.org}}\n" + proxy("http://127.0.0.1:8080"), "env: {set: {GOFLAGS: -mod=mod}}\n" + proxy("http://127.0.0.1:8080")},
}

func proxy(url string) string { return "packages: {proxy: '" + url + "'}" }

func TestChecks(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range checks {
		seen[c.check] = true
		t.Run(c.check+" "+c.hit, func(t *testing.T) {
			got := lintText(t, c.hit)
			i := slices.IndexFunc(got, func(f Finding) bool { return f.Check == c.check })
			if i < 0 {
				t.Fatalf("no finding; got %+v", got)
			}
			f := got[i]
			if f.Severity != c.severity {
				t.Errorf("severity %s, want %s", f.Severity, c.severity)
			}
			if f.Origin.Line < 3 || !strings.HasSuffix(f.Origin.File, "policy.yaml") {
				t.Errorf("origin %s is not where the rule is written", f.Origin)
			}
			if f.Rule == "" || f.Message == "" || strings.Contains(f.Message, canary) || strings.Contains(f.Message, "%!") {
				t.Errorf("rule %q, message %q", f.Rule, f.Message)
			}
		})
		t.Run(c.check+" near miss "+c.miss, func(t *testing.T) {
			for _, f := range lintText(t, c.miss) {
				if f.Check == c.check && f.Severity >= c.severity {
					t.Errorf("unexpected %s %s: %s", f.Severity, f.Rule, f.Message)
				}
			}
		})
	}
	for _, c := range []string{AnyHost, WildcardHost, Address, ControlSocket, BroadPath, RunsLater, Credentials, PersonalData, SecretEnv, HandleEnv,
		MovableDeny, Platform, RealHome, NeverApplies, PartlyBlocked, Redundant, PlainHTTP, CodeHost, ClientEnv, Receiver, ExposureCheck} {
		if !seen[c] {
			t.Errorf("check %s has no test", c)
		}
	}
}

func TestBasePresetIsClean(t *testing.T) {
	base, err := presets.FS.ReadFile("base.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"as a file": string(base), "extended": withBase} {
		if got := Lint(load(t, text)); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// No preset may give up a protection the sandbox exists for (presets/presets.go).
func TestPresetsHaveNoErrors(t *testing.T) {
	names, err := fs.Glob(presets.FS, "*/*.yaml")
	if err != nil || len(names) == 0 {
		t.Fatal(names, err)
	}
	names = append(names, "default.yaml")
	for _, name := range names {
		text := withBase + "extends: [base, " + strings.TrimSuffix(name, ".yaml") + "]\n"
		for _, f := range Lint(load(t, strings.Replace(text, "extends: [base]\n", "", 1))) {
			if f.Severity == Error {
				t.Errorf("%s: %s %s: %s", name, f.Check, f.Rule, f.Message)
			}
		}
	}
}

// What a coding agent and its toolchains plainly need is not worth a warning.
func TestOrdinaryGrantsAreClean(t *testing.T) {
	reads := []string{
		"${workspace}/**", "~/.gitconfig", "~/.config/git/**", "~/.claude.json", "~/.claude/**", "~/.config/opencode/**",
		"/opt/homebrew/**", "/usr/local/**", "/Applications/Xcode.app/**", "/Library/Developer/**", "/Library/Preferences/**",
		"~/.rustup/**", "~/.nvm/**", "~/.bun/**", "~/go/**", "~/Library/Preferences/com.apple.dt.Xcode.plist", "~", "~/Library",
	}
	writes := []string{
		"${workspace}/**", "${tmp}/**", "${state}/**", "~/Library/Caches/mytool/**",
		"~/.local/share/opencode/**", "~/.local/state/opencode/**", "~/.cache/opencode/**", "~/.claude/projects/**", "~/.claude/todos/**",
		"/private/tmp/claude-501/**",
	}
	text := withBase + "filesystem:\n  read: ['" + strings.Join(reads, "', '") + "']\n  write: ['" + strings.Join(writes, "', '") + "']\n" +
		"network: {allow: [registry.npmjs.org, proxy.golang.org, 'localhost:*', 'localhost:8080']}\n" +
		"env: {pass: [EDITOR, 'GIT_*', 'NODE_OPTIONS', 'XDG_*']}\n"
	for _, f := range Lint(load(t, text)) {
		if f.Severity > Info {
			t.Errorf("%s %s %s: %s", f.Severity, f.Check, f.Rule, f.Message)
		}
	}
}

// A measure of breadth must not reward a looser rule.
func TestWiderIsNeverGradedLower(t *testing.T) {
	texts := []string{
		"/**", "/*", "/Users/**", "/Users/*/**", "~", "~/*", "~/**", "~/.*/**", "~/.c*/**", "~/.c*/*/config.json", "~/**/*.json", "~/*/bin/**",
		"~/.config/**", "~/.config/*/config.json", "~/.config/opencode/**", "~/.config/opencode/config.json", "~/.config/g*/**", "~/.config/git/**", "~/.config/gh/**",
		"~/.gitconfig", "~/.gitconfig*", "~/.g*", "~/.claude/**", "~/.claude/settings.json", "~/.claude/projects/**", "~/.claude/**/*.json", "~/.claude*",
		"~/go/**", "~/go/*/tool", "~/go/b*/**", "~/go/bin/**", "~/go/bin/tool", "~/go/pkg/**", "~/.cargo/**", "~/.cargo/bin/x", "~/.cargo/credentials.toml",
		"~/Library/**", "~/Library/*/**", "~/Library/Caches/**", "~/Library/Caches/go-build/**", "~/Library/Keychains/**", "~/Library/Keychains/login.keychain-db", "~/Library/K*/**",
		"/opt/**", "/opt/homebrew/**", "/opt/homebrew/bin/x", "/opt/homebrew/*/x", "/private/**", "/private/tmp/**", "/private/var/folders/**", "/private/var/folders/ab/cd/T/**",
		"/Volumes/**", "/Volumes/Data/**", "~/code/**", "~/code/other/**", "~/.npm*", "~/.npm*/**", "~/.npmrc", "~/.npm/**",
	}
	for _, section := range []func(string) string{read, write} {
		p, _ := load(t, withBase+section(strings.Join(texts, "', '")))
		rules := append(slices.Clone(p.Read), p.Write...)
		rules = slices.DeleteFunc(rules, func(r policy.Rule) bool { return isPreset(r.Origin) })
		if len(rules) != len(texts) {
			t.Fatalf("%d rules, want %d", len(rules), len(texts))
		}
		l, pairs := newLinter(p), 0
		for _, wide := range rules {
			for _, narrow := range rules {
				if wide.Text == narrow.Text || !wide.Path.Covers(narrow.Path) || opensGuarded(l, narrow, wide) {
					continue
				}
				pairs++
				if w, n := worst(l.risks(wide)), worst(l.risks(narrow)); w < n {
					t.Errorf("%s is %s, but %s inside it is %s", wide, w, narrow, n)
				}
			}
		}
		if pairs < 100 {
			t.Errorf("only %d pairs compared", pairs)
		}
	}
}

// opensGuarded reports whether the narrow rule names a place of the guarded
// list that the wide one only spans. The narrow one opens it and the wide one
// does not, so the wide one may be graded lower.
func opensGuarded(l linter, narrow, wide policy.Rule) bool {
	for _, g := range policy.Guarded {
		for _, c := range policy.Places(l.homes, g.At...) {
			f := policy.FloorRule{Rule: policy.Rule{Path: c}}
			if l.p.Names(narrow, f) && !l.p.Names(wide, f) {
				return true
			}
		}
	}
	return false
}

func TestSortedWorstFirst(t *testing.T) {
	got := lintText(t, "filesystem: {read: [/usr/share/**, ~/.config/**, ~/**]}")
	if !slices.IsSortedFunc(got, func(a, b Finding) int { return int(b.Severity - a.Severity) }) || got[0].Severity != Error {
		t.Errorf("%+v", got)
	}
}

// The reader of a finding can edit the policy, not a preset it extends.
func TestPresetRulesAreNotCalledRedundant(t *testing.T) {
	for _, f := range lintText(t, "filesystem: {read: [/usr/**], deny: ['/private/etc/**']}") {
		if isPreset(f.Origin) {
			t.Errorf("%s %s at %s", f.Check, f.Rule, f.Origin)
		}
	}
}

// Real symlinks must not hide a grant, nor change what the text means.
func TestSymlinksDoNotChangeFindings(t *testing.T) {
	text := withBase + "filesystem: {write: [~/.config/**, /tmp/**]}"
	dotfiles := policy.Resolver{Dirs: testDirs, Canon: func(p string) (string, []string) {
		if rest, ok := strings.CutPrefix(p, "/Users/dev/.config"); ok {
			return "/Users/dev/dotfiles/config" + rest, []string{"/Users/dev/.config"}
		}
		return systemLinks(p)
	}}
	want := Lint(load(t, text))
	got := Lint(loadWith(t, text, dotfiles))
	if len(want) != len(got) || len(got) < 2 {
		t.Fatalf("%d findings with symlinks, %d without", len(got), len(want))
	}
	for i := range got {
		if got[i].Check != want[i].Check || got[i].Message != want[i].Message {
			t.Errorf("got %+v, want %+v", got[i], want[i])
		}
	}
}

func TestSummarize(t *testing.T) {
	p, doc := load(t, withBase+"filesystem: {read: [~/.npmrc, /usr/share/**], write: [~/**]}\nnetwork: {deny: [t.example.com]}\nenv: {set: {A: b}}")
	_, only := load(t, withBase)
	base := Summarize(only, nil).Rules
	if base == 0 {
		t.Error("no rules in base")
	}
	got := Summarize(doc, Lint(p, doc))
	want := Summary{Errors: 1, Warnings: 1, Infos: 2, Rules: base + 5, RulesOutsidePresets: 5}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// A workspace may not be or hold a place that lint calls shared, so the two
// lists must agree.
func TestSharedPlacesAgreeWithPolicy(t *testing.T) {
	var here []string
	for _, p := range shared {
		here = append(here, p.at...)
	}
	slices.Sort(here)
	there := slices.Sorted(slices.Values(policy.Shared))
	if !slices.Equal(here, there) {
		t.Errorf("lint's shared places differ from policy.Shared:\nlint:   %v\npolicy: %v", here, there)
	}
}

// Every control socket on the floor is also named by lint, which says what it
// is.
func TestControlSocketsAgreeWithPolicy(t *testing.T) {
	var here []string
	for _, p := range controlSockets {
		here = append(here, p.at...)
	}
	for _, s := range policy.ControlSockets {
		if !slices.Contains(here, s) {
			t.Errorf("%s is on the floor, but lint does not say what it is", s)
		}
	}
}

// A rule that names a file of filesystem.guard_write opens it, and lint says
// so; a wider rule opens nothing there, and is no cause for a warning.
func TestRuleThatOpensAGuardedFile(t *testing.T) {
	const guard = "filesystem:\n  guard_write: ['${workspace}/**/.envrc']\n  write: ['${workspace}/**'"
	has := func(fs []Finding, rule string) bool {
		return slices.ContainsFunc(fs, func(f Finding) bool {
			return f.Check == RunsLater && f.Severity == Warning && f.Rule == rule && strings.Contains(f.Message, "filesystem.guard_write ${workspace}/**/.envrc")
		})
	}
	fs := lintText(t, guard+", '${workspace}/sub/.envrc']\n")
	if !has(fs, "filesystem.write ${workspace}/sub/.envrc") {
		t.Errorf("no warning: %+v", fs)
	}
	if slices.ContainsFunc(fs, func(f Finding) bool { return f.Check == Redundant }) {
		t.Errorf("the rule that opens the file is called redundant: %+v", fs)
	}
	if fs := lintText(t, guard+"]\n"); slices.ContainsFunc(fs, func(f Finding) bool { return f.Check == RunsLater }) {
		t.Errorf("a warning without a rule that opens the file: %+v", fs)
	}
}

// What describe tells the owner: what of value can be read, where data can go,
// and which files that run later can be changed.
func TestExposes(t *testing.T) {
	x := Exposes(load(t, withBase+`filesystem:
  read: ['~/.config/gh/**', '~/notes/**']
  write: ['${workspace}/**', '~/.local/bin/**']
  watch_write: ['${workspace}/**/Makefile']
network: {allow: [github.com, example.com, registry.npmjs.org, '*', 'localhost:*']}
env: {pass: [NPM_TOKEN, EDITOR]}
`))
	want := Exposure{
		Values: []string{"~/.config/gh/** (credentials)", "~/notes/**, in the account's real home", "~/.local/bin/**, in the account's real home", "the variable NPM_TOKEN"},
		Hosts:  []string{"github.com (a code host)", "example.com", "registry.npmjs.org (a package registry)", "* (any host)"},
		Sinks:  []string{"github.com (a code host)", "* (any host)"},
		Later:  []string{"~/.local/bin/**", "${workspace}/**/Makefile (watched)"},
	}
	x.sink = nil
	if !slices.Equal(x.Values, want.Values) || !slices.Equal(x.Hosts, want.Hosts) || !slices.Equal(x.Sinks, want.Sinks) || !slices.Equal(x.Later, want.Later) {
		t.Errorf("got  %+v\nwant %+v", x, want)
	}
	if x := Exposes(load(t, withBase+throwaway+read("~/notes/**")+"\n"+connect("github.com"))); len(x.Values) != 0 || len(x.Sinks) != 1 {
		t.Errorf("throwaway home: %+v", x)
	}
}

func TestReceiverKind(t *testing.T) {
	for host, want := range map[string]string{
		"pastebin.com": "a paste site", "PasteBin.com.": "a paste site", "x.y.trycloudflare.com": "a tunnel", "trycloudflare.com": "",
		"example.com": "", "github.com.example.com": "", "b.s3.amazonaws.com": "object storage", "registry.npmjs.org": "a package registry",
	} {
		if got := ReceiverKind(host); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
}
