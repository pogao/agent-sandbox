package generate

import (
	"reflect"
	"testing"

	"github.com/pogao/agent-sandbox/internal/policy"
)

// The presets that answer the most come first, a preset that adds nothing is
// left out, and what a preset denies counts as answered.
func TestFits(t *testing.T) {
	trace := enforced(`
		read /opt/homebrew/Cellar/node/26/bin/node | node | denied
		read /opt/homebrew/lib/node_modules/npm/cli.js | node | denied
		write ~/.npm/_logs/a | node | denied
		write /private/tmp/agent-501/x.sock | agent | denied
		read ~/code/other/README.md | agent | denied
		read ${workspace}/main.go | agent`)
	known := map[string]*policy.Policy{}
	for name, text := range map[string]string{
		"homebrew": "filesystem: {read: [/opt/homebrew/**]}",
		"node":     "filesystem: {read: [/opt/homebrew/lib/node_modules/**], write: [~/.npm/**]}",
		"agent":    "filesystem: {deny: [/private/tmp/agent-*/**]}",
		"go":       "filesystem: {write: [~/go/pkg/**]}",
	} {
		known[name] = resolved(t, "version: 0\nexec: {default: allow}\n"+text, trace)
	}
	p := resolved(t, "version: 0\nexec: {default: allow}\nfilesystem: {read: ['${workspace}/**']}", trace)
	fits, undecided := Fits(p, trace, known)
	want := []Fit{{"homebrew", 2}, {"agent", 1}, {"node", 1}}
	if !reflect.DeepEqual(fits, want) || undecided != 5 {
		t.Errorf("got %v of %d, want %v of 5", fits, undecided, want)
	}

	recorded := observed(`write ~/.npm/_logs/a | node | denied`)
	if fits, undecided := Fits(p, recorded, known); len(fits) != 0 || undecided != 0 {
		t.Errorf("a write that recording refused picks %v of %d", fits, undecided)
	}
}
