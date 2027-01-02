package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
)

const keptLogin = "/Users/dev/Library/Application Support/asbx/codex/auth.json"

// linkCanon follows the made-up links, longest first, as Canon does: a link at
// the end of the path too, and it names each link where it lies.
func linkCanon(links map[string]string) func(string) (string, []string) {
	return func(p string) (string, []string) {
		var met []string
		for range 8 {
			moved := false
			for at, to := range links {
				if rest, ok := strings.CutPrefix(p, at); ok && (rest == "" || rest[0] == '/') {
					met = append(met, at)
					p, moved = to+rest, true
					break
				}
			}
			if !moved {
				break
			}
		}
		return p, met
	}
}

func resolveWith(t *testing.T, dirs Dirs, links map[string]string, doc *Document) *Policy {
	t.Helper()
	doc.ExecDefault = Text{Value: "allow"}
	p, err := Resolver{Dirs: dirs, Canon: linkCanon(links)}.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The sign-in that asbx keeps for Codex is on the sensitive list of every
// run, in both homes. Opening it, as a run given --allow-paid-models does,
// lets only a rule that names it in, and leaves the copy in a throwaway home
// closed.
func TestCodexLoginIsOnTheFloor(t *testing.T) {
	dirs := Dirs{Home: "/private/tmp/home", RealHome: "/Users/dev", Workspace: "/Users/dev/proj", Tmp: "/private/tmp/run"}
	copyInHome := "/private/tmp/home/Library/Application Support/asbx/codex/auth.json"
	wide := &Document{Write: []Text{{Value: "${realhome}/**"}, {Value: "~/**"}}}
	named := &Document{Write: []Text{{Value: "${realhome}/Library/Application Support/asbx/codex/auth.json"}, {Value: "~/**"}}}
	for name, doc := range map[string]*Document{"wide": wide, "named": named} {
		p := resolveWith(t, dirs, nil, doc)
		for _, target := range []string{keptLogin, copyInHome} {
			for _, kind := range []event.Kind{event.FSRead, event.FSWrite} {
				if d := Decide(p, event.Event{Kind: kind, Target: target}); d.Allow || !IsCodexLogin(d) {
					t.Errorf("%s: %s %s: %+v", name, kind, target, d)
				}
			}
		}
		// No run can make the directory of asbx above it, as a link that
		// would lead the owner's next sign-in elsewhere, nor write beside it.
		for _, target := range []string{"/Users/dev/Library/Application Support/asbx", "/Users/dev/Library/Application Support/asbx/other/x"} {
			if d := Decide(p, event.Event{Kind: event.FSWrite, Target: target}); d.Allow || !IsCodexLogin(d) {
				t.Errorf("%s: write %s: %+v", name, target, d)
			}
		}
		opened := *p
		opened.OpenCodexLogin()
		if d := Decide(p, event.Event{Kind: event.FSRead, Target: keptLogin}); !IsCodexLogin(d) {
			t.Errorf("%s: opening a copy of the policy opened the original: %+v", name, d)
		}
		d := Decide(&opened, event.Event{Kind: event.FSWrite, Target: keptLogin})
		if name == "wide" && (d.Allow || d.Reason != ByGuard) || name == "named" && !d.Allow {
			t.Errorf("%s, opened: %+v", name, d)
		}
		if d := Decide(&opened, event.Event{Kind: event.FSRead, Target: copyInHome}); d.Allow || !IsCodexLogin(d) {
			t.Errorf("%s, opened: the copy in the throwaway home: %+v", name, d)
		}
	}
}

// A link that a run left in asbx's own directories does not move an allow
// rule: the rule stays as written, and the kernel, which checks where a link
// leads, allows nothing through it. A deny rule still covers both ends.
func TestAllowRulesDoNotFollowLinksInAsbxDirectories(t *testing.T) {
	dirs := Dirs{Home: "/Users/dev", RealHome: "/Users/dev", Workspace: "/Users/dev/proj", Tmp: "/private/tmp/run"}
	state := dirs.State()
	for name, c := range map[string]struct {
		links  map[string]string
		rule   string
		target string
		held   string
	}{
		"the sign-in a link": {map[string]string{keptLogin: "/Users/dev/.claude/settings.json"},
			"${realhome}/Library/Application Support/asbx/codex/auth.json", "/Users/dev/.claude/settings.json", keptLogin},
		"the lock a link": {map[string]string{keptLogin + ".lock": "/Users/dev/.zshrc"},
			"${realhome}/Library/Application Support/asbx/codex/auth.json.lock", "/Users/dev/.zshrc", keptLogin + ".lock"},
		"the kept directory a link": {map[string]string{"/Users/dev/Library/Application Support/asbx/codex": "/Users/dev/.claude"},
			"${realhome}/Library/Application Support/asbx/codex/.auth-*", "/Users/dev/.claude/.auth-x", "/Users/dev/Library/Application Support/asbx/codex"},
		"a directory above it a link": {map[string]string{"/Users/dev/Library/Application Support": "/Users/dev/.config"},
			"${realhome}/Library/Application Support/asbx/codex/auth.json", "/Users/dev/.config/asbx/codex/auth.json", "/Users/dev/Library/Application Support"},
		"${state}/codex a link": {map[string]string{state + "/codex": "/Users/dev/.claude"},
			"${state}/codex/**", "/Users/dev/.claude/settings.json", state + "/codex"},
	} {
		t.Run(name, func(t *testing.T) {
			p := resolveWith(t, dirs, c.links, &Document{Write: []Text{{Value: c.rule}}, Deny: []Text{{Value: "${state}/codex/secret/**"}}})
			if d := Decide(p, event.Event{Kind: event.FSWrite, Target: c.target}); d.Allow && strings.Contains(d.Rule, c.rule) {
				t.Errorf("the rule follows the link: %+v", d)
			}
			if !slices.Contains(p.HeldLinks, c.held) {
				t.Errorf("held links %q, want %s", p.HeldLinks, c.held)
			}
			if slices.ContainsFunc(p.Write, func(r Rule) bool {
				return r.Text == c.rule && !strings.HasPrefix(r.Path.String(), "/Users/dev/Library/")
			}) {
				t.Errorf("rules %v", p.Write)
			}
		})
	}
	// A deny rule follows the link, and covers both ends.
	p := resolveWith(t, dirs, map[string]string{state + "/codex": "/Users/dev/.claude"},
		&Document{Write: []Text{{Value: "/**"}}, Deny: []Text{{Value: "${state}/codex/**"}}})
	check(t, p, []want{{event.FSWrite, "/Users/dev/.claude/x", false, ByDeny}, {event.FSWrite, state + "/codex", false, ByDeny}})
	// Links elsewhere are followed as before.
	p = resolveWith(t, dirs, map[string]string{"/Users/dev/proj/data": "/Volumes/big/data"}, &Document{Write: []Text{{Value: "${workspace}/data/**"}}})
	check(t, p, []want{{event.FSWrite, "/Volumes/big/data/x", true, ByAllow}})
	if len(p.HeldLinks) != 0 {
		t.Errorf("held %q", p.HeldLinks)
	}
	// So is a home that lies elsewhere, and a link above it.
	p = resolveWith(t, dirs, map[string]string{"/Users/dev": "/Volumes/home/dev"},
		&Document{Write: []Text{{Value: "${realhome}/Library/Application Support/asbx/codex/auth.json"}}})
	if len(p.HeldLinks) != 0 || !slices.ContainsFunc(p.Write, func(r Rule) bool { return strings.HasPrefix(r.Path.String(), "/Volumes/home/dev/Library/") }) {
		t.Errorf("held %q, rules %v", p.HeldLinks, p.Write)
	}
}

// home.copy_in never copies the sign-in that asbx keeps for Codex.
func TestCopyInRefusesTheCodexLogin(t *testing.T) {
	for entry, refused := range map[string]bool{
		"~/Library/Application Support/asbx/codex/auth.json": true,
		"~/Library/Application Support/asbx/codex":           true,
		"~/Library/Application Support/asbx":                 true,
		"~/Library/Application Support/asbx/other":           true,
		"~/Library/Application Support":                      true,
		"~/Library":                                          true,
		"~/Library/application support/ASBX/codex/auth.json": true,
		"~/Library/Application Support/asbx-other":           false,
		"~/.gitconfig":                                       false,
	} {
		_, err := tryLoad(t, "version: 0\nextends: [base]\nhome: {copy_in: ['"+entry+"']}\n")
		if got := err != nil && strings.Contains(err.Error(), "may not copy from ~/Library/Application Support/asbx, where asbx keeps the sign-in of Codex"); got != refused {
			t.Errorf("%s: %v", entry, err)
		}
	}
}
