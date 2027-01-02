package generate

import (
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

// A draft gives the run the real home, so with an agent preset it says at the
// top what asbx policy lint says about it.
func TestGenerateWarnsOfAnAgentInTheRealHome(t *testing.T) {
	for _, c := range []struct {
		extends []string
		warns   bool
	}{
		{[]string{"base", "agent/claude"}, true},
		{[]string{"base", "agent/opencode"}, true},
		{[]string{"base"}, false},
		{[]string{"default", "agent/claude"}, false}, // a throwaway home
	} {
		doc, err := policy.Loader{Presets: presets.FS}.LoadBuiltin(c.extends)
		if err != nil {
			t.Fatal(err)
		}
		d, err := Generate(doc, c.extends, inputs(observed(`read ${workspace}/main.go`)), setting("default"))
		if err != nil {
			t.Fatal(err)
		}
		y := d.YAML()
		if !c.warns {
			if !strings.HasPrefix(y, "# Draft from") {
				t.Errorf("%v: %s", c.extends, y)
			}
			continue
		}
		head, _, _ := strings.Cut(y, "# Draft from")
		joined := strings.ReplaceAll(head, "\n# ", " ")
		want := "# Warning (asbx policy lint, real-home-agent): with the account's real home, " + c.extends[1] + " lets the run read the login of "
		if !strings.HasPrefix(joined, want) {
			t.Errorf("%v: draft begins\n%s\nwant %q", c.extends, head, want)
		}
		if !strings.Contains(joined, "and the transcript of every past session, ~/") {
			t.Errorf("%v: the warning does not name the transcripts:\n%s", c.extends, head)
		}
		for _, l := range strings.Split(strings.TrimSuffix(head, "\n"), "\n") {
			if !strings.HasPrefix(l, "# ") || len(l) > 78 {
				t.Errorf("%v: line %q", c.extends, l)
			}
		}
	}
}
