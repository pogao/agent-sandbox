package generate

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

func suggest(t testing.TB, text string, o Options, traces ...*event.Trace) *Advice {
	t.Helper()
	adv, err := Suggest(document(t, text), inputs(traces...), o)
	if err != nil {
		t.Fatal(err)
	}
	return adv
}

// ladder writes a suggestion as its options, narrowest first.
func ladder(s Suggestion) string {
	var out []string
	for i, o := range s.Options {
		text := string(o.Severity()) + " " + strings.Join(rulesOf(o.Rules), " + ")
		if i == s.General {
			text = "[" + text + "]"
		}
		out = append(out, text)
	}
	return strings.Join(out, " < ")
}

// The options come from narrow to wide, each with its own severity. The one in
// brackets is what generate would write.
func TestSuggestOptions(t *testing.T) {
	for _, c := range []struct {
		name, lines string
		want        []string
	}{
		{"an exact path, then its directory", `read ~/.config/git/ignore | git | denied`,
			[]string{"[low read ~/.config/git/ignore] < medium read ~/.config/git/**"}},
		{"nothing wider below a ceiling", `read ~/.gitconfig | git | denied`,
			[]string{"[low read ~/.gitconfig]"}},
		{"nothing wider next to a sensitive path", `write ~/.local/share/fish/x | fish | denied`,
			[]string{"[low write ~/.local/share/fish/x]"}},
		{"the paths, then the directory, then the one above", `
			write ~/.config/tool/sub/a | node | denied
			write ~/.config/tool/sub/b | node | denied
			write ~/.config/tool/sub/c | node | denied`,
			[]string{"low write ~/.config/tool/sub/a + write ~/.config/tool/sub/b + write ~/.config/tool/sub/c < [medium write ~/.config/tool/sub/**] < medium write ~/.config/tool/**"}},
		{"one file of an installed package", `read /opt/homebrew/lib/node_modules/npm/lib/cli.js | node | denied`,
			[]string{"low read /opt/homebrew/lib/node_modules/npm/lib/cli.js < [low read /opt/homebrew/lib/node_modules/npm/**] < medium read /opt/homebrew/lib/node_modules/**"}},
		{"a package with a scope", `read /opt/homebrew/lib/node_modules/@acme/tool/cli.js | node | denied`,
			[]string{"low read /opt/homebrew/lib/node_modules/@acme/tool/cli.js < [low read /opt/homebrew/lib/node_modules/@acme/tool/**] < medium read /opt/homebrew/lib/node_modules/@acme/**"}},
		// Programs on PATH and package stores are on the guarded list.
		{"writing to an installed package is never suggested", `write /opt/homebrew/lib/node_modules/npm/lib/cli.js | node | denied`, nil},
		{"a package store is never suggested", `write ~/.npm | node | denied`, nil},
		{"a store and a file named after it", `
			write ~/.npm | node | denied
			write ~/.npm.lock | node | denied`,
			[]string{"[low write ~/.npm.lock]"}},
		{"a directory for programs that could not be created", `write ~/.local/share/bin | node | denied`,
			[]string{"[low write ~/.local/share/bin] < medium write ~/.local/share/bin/**"}},
		{"a directory that could not be listed", `read ~/code/other | ls | denied`,
			[]string{"[low read ~/code/other] < medium read ~/code/other/** < medium read ~/code/**"}},
		{"a file is no directory", `read ~/code/other | cat | denied`,
			[]string{"[low read ~/code/other] < medium read ~/code/**"}},
		{"a file whose attributes ls read", "read ~/code/notes.txt | cat | denied\nxattr ~/code/notes.txt | ls | denied",
			[]string{"[low read ~/code/notes.txt] < medium read ~/code/**"}},
		{"a directory whose attributes ls read first", "xattr ~/code/other | ls | denied\nread ~/code/other | ls | denied",
			[]string{"[low read ~/code/other] < medium read ~/code/other/** < medium read ~/code/**"}},
		{"a file that is called bin", `read ~/code/bin | cat | denied`,
			[]string{"[low read ~/code/bin] < medium read ~/code/**"}},
		// Personal files are on the guarded list, even for a listing.
		{"a listing of private things", "read ~/Library/Messages | ls | denied\nread ~/Library/Mail/V10 | ls | denied", nil},
		{"a listing of a directory that holds everything", `read ~/Documents | ls | denied`, nil},
		{"a listing of a directory that leads to secrets", `read ~/.local/share/fish | ls | denied`,
			[]string{"[low read ~/.local/share/fish]"}},
		{"a package with its version in the name", `read /opt/homebrew/Cellar/openssl@3/3.6/lib/libssl.dylib | node | denied`,
			[]string{"low read /opt/homebrew/Cellar/openssl@3/3.6/lib/libssl.dylib < [low read /opt/homebrew/Cellar/openssl@3/**] < medium read /opt/homebrew/Cellar/**"}},
		{"a state directory that could not be created", `write ~/.cache/tool | node | denied`,
			[]string{"low write ~/.cache/tool < [medium write ~/.cache/tool/**]"}},
		{"a file next to the state directories", `write ~/.cache/tool.lock | node | denied`,
			[]string{"[low write ~/.cache/tool.lock]"}},
		{"a state directory", `write ~/.cache/tool/models.json | node | denied`,
			[]string{"low write ~/.cache/tool/models.json < [medium write ~/.cache/tool/**]"}},
		{"a random name is never offered as it is", `write ~/.config/tool/session-0f2b8c9e-1d5a-4c3b-9e8f-7a6b5c4d3e2f.json | node | denied`,
			[]string{"[low write ~/.config/tool/session-*.json] < medium write ~/.config/tool/**"}},
		{"a denied temporary file stands for the file it would become", `write ~/.tool.json.tmp.4711.1767070000000 | node | denied`,
			[]string{"[low write ~/.tool.json*]"}},
		{"the workspace", `write ${workspace}/src/a.go | node | denied`,
			[]string{"low write ${workspace}/src/a.go < [low write ${workspace}/**]"}},
		{"one host", `host api.example.com:443 | proxy | denied`,
			[]string{"[low net api.example.com]"}},
		{"two hosts of one domain", "host a.example.com:443 | proxy | denied\nhost b.example.com:443 | proxy | denied",
			[]string{"[low net a.example.com] < broad net *.example.com", "[low net b.example.com] < broad net *.example.com"}},
		{"a fixed port, then any port", `listen 3000 | node | denied`,
			[]string{"low net localhost:3000 < [low net localhost:*]"}},
		{"a random port", `listen 0 | node | denied`,
			[]string{"[low net localhost:*]"}},
		{"the run's own socket", `bind ${tmp}/s-123456.sock | node | denied`,
			[]string{"low net unix:${tmp}/s-*.sock < [low net unix:${tmp}/**]"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for _, s := range suggest(t, basePolicy, setting("default"), enforced(c.lines)).Suggestions {
				got = append(got, ladder(s))
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(c.want, "\n  "))
			}
		})
	}
}

const suggestPolicy = `version: 0
extends: [base]
filesystem:
  read:
    - ~/.config/git/config
    - ~/.tool/**
  write:
    - ${workspace}/**
  deny:
    - ${workspace}/secrets/**
network:
  allow:
    - a.example.com
    - localhost:8080
  deny:
    - telemetry.example.com
`

// Every suggestion says how severe it is, which rule it widens, and how many
// traces need it.
func TestSuggestLabels(t *testing.T) {
	yaml := suggest(t, suggestPolicy, setting("default"), enforced(`
		read ~/.config/git/ignore | git | denied
		write ~/.tool/state | node | denied
		host b.example.com:443 | proxy | denied
		host a.example.com:80 | proxy | denied
		listen 0 | node | denied`), enforced(`
		read ~/.config/git/ignore | gh | denied`)).YAML(false)
	for _, want := range []string{
		"# 1. severity low, a new rule, needed by 2 of 2 traces\n    - ~/.config/git/ignore  # 2 events in 2 of 2 traces by gh, git\n",
		"or wider, severity medium, widens filesystem.read ~/.config/git/config (",
		"severity low, widens filesystem.read ~/.tool/** (",
		"severity low, a new rule, needed by 1 of 2 traces\n    - b.example.com",
		"or wider, severity broad, widens network.allow a.example.com (",
		"severity low, widens network.allow a.example.com (",
		"severity low, widens network.allow localhost:8080 (",
	} {
		if !strings.Contains(yaml, want) {
			t.Errorf("no %q in\n%s", want, yaml)
		}
	}
}

// What a rule or the sensitive list decided is listed and never suggested, and
// neither is what no rule could allow.
func TestSuggestLeavesDecisionsAlone(t *testing.T) {
	trace := enforced(`
		read ${workspace}/secrets/key | node | denied
		host telemetry.example.com:443 | proxy | denied
		read ~/.ssh/id_ed25519 | ssh | denied
		read ${realhome}/Library/Application Support/asbx/codex/auth.json | codex | denied
		connect 22 | ssh | denied
		connect 5432 | psql | denied
		host 192.0.2.7:443 | proxy | denied
		socket /private/var/run/docker.sock | docker | denied
		socket /private/var/run/mDNSResponder | node | denied
		mach com.apple.SecurityServer | node | denied
		mach com.apple.logd | node
		mach com.apple.TrustEvaluationAgent | curl | denied
		mach com.apple.trustd.agent | node | denied
		read ${workspace}/a | node | denied
		read ~/.new | node | denied`)
	trace.BusyPorts = []int{5432}
	adv := suggest(t, suggestPolicy, setting("default"), trace)
	if got, want := rulesOf(adv.Rules(false)), []string{"read ~/.new"}; !slices.Equal(got, want) {
		t.Errorf("suggested %q, want %q", got, want)
	}
	for title, want := range map[string]int{
		"Denied by a rule": 2, "On the built-in": 3, "Direct": 1, "Loopback ports": 1, "Addresses": 1, "Unix sockets": 1, "System operations": 1,
		// They fetch addresses named in a certificate, around the proxy.
		"System services that check certificates": 1,
	} {
		if got := noteItems(adv.Notes, title); len(got) != want {
			t.Errorf("%s: %q, want %d", title, got, want)
		}
	}
	if items := noteItems(adv.Notes, "Denied by a rule"); len(items) == 2 && !strings.Contains(items[1], "filesystem.deny ${workspace}/secrets/** (") {
		t.Errorf("the deciding rule is not named: %q", items)
	}
	if !strings.Contains(adv.Review(), "1 event denied in the run but allowed by the policy as it is now") {
		t.Errorf("the settled denial is not mentioned:\n%s", adv.Review())
	}
}

// From an observed run, what the run used counts, and what observe mode denied
// is only a request.
func TestSuggestFromObservedRun(t *testing.T) {
	adv := suggest(t, suggestPolicy, setting("default"), observed(`
		read ~/.gitconfig | git
		write ~/.cache/tool/x | node | denied`))
	if got, want := rulesOf(adv.Rules(true)), []string{"read ~/.gitconfig"}; !slices.Equal(got, want) {
		t.Errorf("suggested %q, want %q", got, want)
	}
	if got := noteItems(adv.Notes, "Denied while recording"); len(got) != 1 || !strings.Contains(got[0], "~/.cache/tool/**") {
		t.Errorf("requests %q", got)
	}
}

func TestSuggestNothing(t *testing.T) {
	adv := suggest(t, suggestPolicy, setting("default"), enforced("read ${workspace}/a"))
	if got := adv.YAML(false); got != "# Nothing to add.\nversion: 0\n" {
		t.Errorf("got %q", got)
	}
}

// underPolicy records a run again as the policy would have let it go.
func underPolicy(p *policy.Policy, trace *event.Trace) *event.Trace {
	out := *trace
	out.Mode, out.Records = "enforce", nil
	for _, r := range trace.Records {
		one := event.Trace{Header: trace.Header, Records: []event.Record{r}}
		if policy.Decide(p, one.Events()[0]).Allow {
			r.Verdict = event.Allow
		} else {
			r.Verdict = event.Deny
		}
		out.Records = append(out.Records, r)
	}
	return &out
}

// Starting from nothing but base, one round of suggestions, narrow or general,
// is a policy file that lets the same run pass.
func TestSuggestReachesAPass(t *testing.T) {
	trace := session(t, 3, devDirs, "opencode", "go-test", "git")
	trace.Records = slices.DeleteFunc(trace.Records, func(r event.Record) bool {
		return r.Verdict == event.Deny || strings.HasPrefix(r.RawOp, "network-") || r.RawOp == "mach-lookup"
	})
	run := underPolicy(resolved(t, basePolicy, trace), trace)
	for _, general := range []bool{false, true} {
		adv := suggest(t, basePolicy, setting("default"), run)
		_, additions, _ := strings.Cut(adv.YAML(general), "version: 0\n")
		if no, total := refused(resolved(t, basePolicy+additions, trace), trace); len(no) > 0 || total < 50 {
			t.Errorf("general %v: %d of %d still denied: %+v\n%s", general, len(no), total, no, additions)
		}
	}
}

var tempFile = regexp.MustCompile(`/[^ ]*/policy\.yaml`)

func TestGoldenSuggestions(t *testing.T) {
	trace := session(t, 1, devDirs, "claude", "npm", "git")
	adv := suggest(t, suggestPolicy, setting("default"), underPolicy(resolved(t, suggestPolicy, trace), trace))
	golden(t, "suggest-claude-node.yaml", tempFile.ReplaceAllString(adv.YAML(false), "policy.yaml"))
	golden(t, "suggest-claude-node.review.md", tempFile.ReplaceAllString(adv.Review(), "policy.yaml"))
}

func TestSuggestIgnoresOrder(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for seed := range 30 {
		a, b := randomTrace(r, 60), randomTrace(r, 60)
		b.Mode = "enforce"
		one, two := suggest(t, suggestPolicy, setting("default"), a, b), suggest(t, suggestPolicy, setting("default"), b, a)
		// The loader names a file in a new temporary directory each time.
		strip := func(s string) string { return tempFile.ReplaceAllString(s, "policy.yaml") }
		if strip(one.YAML(true)+one.YAML(false)+one.Review()) != strip(two.YAML(true)+two.YAML(false)+two.Review()) {
			t.Fatalf("seed %d: order matters:\n%s\n---\n%s", seed, one.YAML(false), two.YAML(false))
		}
		document(t, "extends: [base]\n"+one.YAML(false))
		document(t, "extends: [base]\n"+one.YAML(true))
	}
}
