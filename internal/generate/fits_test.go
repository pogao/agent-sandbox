package generate

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// The presets that answer the most come first, a preset that adds nothing is
// left out, and what a preset denies or does without counts as answered.
func TestFits(t *testing.T) {
	trace := enforced(`
		read /opt/homebrew/Cellar/node/26/bin/node | node | denied
		read /opt/homebrew/lib/node_modules/npm/cli.js | node | denied
		write ~/.npm/_logs/a | node | denied
		write /private/tmp/agent-501/x.sock | agent | denied
		read ~/code/other/README.md | agent | denied
		mach com.apple.trustd.agent | go | denied
		mach com.example.odd | go | denied
		read ${workspace}/main.go | agent`)
	known := map[string]*policy.Policy{}
	for name, text := range map[string]string{
		"homebrew": "filesystem: {read: [/opt/homebrew/**]}",
		"node":     "filesystem: {read: [/opt/homebrew/lib/node_modules/**], write: [~/.npm/**]}",
		"agent":    "filesystem: {deny: [/private/tmp/agent-*/**]}",
		"go":       "filesystem: {write: [~/go/pkg/**]}\nplatform: {macos: {not_needed: [com.apple.trustd.agent]}}",
	} {
		known[name] = resolved(t, "version: 0\nexec: {default: allow}\n"+text, trace)
	}
	p := resolved(t, "version: 0\nexec: {default: allow}\nfilesystem: {read: ['${workspace}/**']}", trace)
	fit := func(tr *event.Trace, denied bool, presets map[string]*policy.Policy) (string, int) {
		fits, undecided := Fits([]Judged{{tr, p, presets}}, denied)
		var out []string
		for _, f := range fits {
			out = append(out, fmt.Sprintf("%s %d %s", f.Preset, f.Answers, f.Seen[0]))
		}
		return strings.Join(out, "\n"), undecided
	}
	want := "homebrew 2 fs.read /opt/homebrew/Cellar/node/26/bin/node\nagent 1 fs.write /private/tmp/agent-501/x.sock\ngo 1 platform mach-lookup com.apple.trustd.agent\nnode 1 fs.write ~/.npm/_logs/a"
	if got, undecided := fit(trace, true, known); got != want || undecided != 6 {
		t.Errorf("got\n%s\nof %d, want\n%s\nof 6", got, undecided, want)
	}

	for _, tt := range []struct {
		name, line string
		undecided  int
	}{
		{"a write that recording refused", "write ~/.npm/_logs/a | node | denied", 0},
		{"a port that some program opened", "listen localhost:0 | server.test", 1},
	} {
		if got, undecided := fit(observed(tt.line), false, map[string]*policy.Policy{
			"node": resolved(t, "version: 0\nexec: {default: allow}\nfilesystem: {write: [~/.npm/**]}\nnetwork: {allow: ['localhost:*']}", trace),
		}); got != "" || undecided != tt.undecided {
			t.Errorf("%s picks %q of %d", tt.name, got, undecided)
		}
	}

	// Every preset includes base here, so all of them answer what base does.
	with := map[string]*policy.Policy{
		"base":  resolved(t, "version: 0\nexec: {default: allow}\nfilesystem: {read: [/usr/**]}", trace),
		"agent": resolved(t, "version: 0\nexec: {default: allow}\nfilesystem: {read: [/usr/**, /opt/**]}", trace),
	}
	if got, _ := fit(observed("read /usr/lib/x | sh"), false, with); got != "base 1 fs.read /usr/lib/x" {
		t.Errorf("a policy without base is told to add %q", got)
	}
}
