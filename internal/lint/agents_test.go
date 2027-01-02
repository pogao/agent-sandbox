package lint

import (
	"strings"
	"testing"
)

func TestRealHomeAgent(t *testing.T) {
	const claudeState = "the login of Claude Code, ~/.claude/.credentials.json, and the transcript of every past session, ~/.claude/projects/, ~/.claude/history.jsonl"
	const opencodeState = "the login of opencode, ~/.local/share/opencode/auth.json, and the transcript of every past session, ~/.local/share/opencode/opencode.db"
	for _, c := range []struct {
		name, text   string
		rule, origin string // "" for no finding
		says         []string
	}{
		{"set to real", "extends: [base, agent/claude]\nhome: {mode: real}\n", "home.mode real", "policy.yaml:3:", []string{"agent/claude lets the run read " + claudeState}},
		{"not set", "extends: [base, agent/claude]\n", "home.mode not set, so real", "preset:agent/claude", []string{claudeState}},
		{"opencode", "extends: [base, agent/opencode]\n", "home.mode not set, so real", "preset:agent/opencode", []string{opencodeState}},
		{"both, in order", "extends: [base, agent/opencode, agent/claude]\n", "home.mode not set, so real", "preset:agent/claude", []string{"agent/claude lets the run read " + claudeState + "; agent/opencode lets the run read " + opencodeState}},
		{"only what can be read", "extends: [base, agent/claude]\nfilesystem: {deny: ['~/.claude/projects/**', '~/.claude/history.jsonl']}\n", "home.mode not set, so real", "preset:agent/claude",
			[]string{"agent/claude lets the run read the login of Claude Code, ~/.claude/.credentials.json. "}},
		{"only the transcripts", "extends: [base, agent/opencode]\nfilesystem: {deny: ['~/.local/share/opencode/auth.json']}\n", "home.mode not set, so real", "preset:agent/opencode",
			[]string{"the transcript of every past session of opencode, ~/.local/share/opencode/opencode.db"}},
		{"nothing can be read", "extends: [base, agent/claude]\nfilesystem: {deny: ['~/.claude/**']}\n", "", "", nil},
		{"a throwaway home", "extends: [base, agent/claude]\nhome: {mode: throwaway}\n", "", "", nil},
		{"the default", "extends: [default, agent/claude, agent/opencode]\n", "", "", nil},
		{"no agent", "extends: [base]\nhome: {mode: real}\nfilesystem: {write: ['~/.claude/**']}\n", "", "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got []Finding
			for _, f := range Lint(load(t, "version: 0\n"+c.text)) {
				if f.Check == RealHomeAgent {
					got = append(got, f)
				}
			}
			if c.rule == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("got %+v, want one finding", got)
			}
			f := got[0]
			if f.Severity != Warning || f.Rule != c.rule || !strings.Contains(f.Origin.String(), c.origin) {
				t.Errorf("%s %q at %s, want warning %q at %s", f.Severity, f.Rule, f.Origin, c.rule, c.origin)
			}
			for _, s := range append(c.says, "with the account's real home", "home.mode: throwaway") {
				if !strings.Contains(f.Message, s) {
					t.Errorf("message %q\nlacks %q", f.Message, s)
				}
			}
		})
	}
}
