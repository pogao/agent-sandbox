package generate

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/policy"
)

// apps lets a program look into n applications.
func apps(n int, rest string) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "read /Applications/App%d.app/Contents | %s\n", i, rest)
	}
	return b.String()
}

func TestSearchOfTheDiskIsNoReasonForARule(t *testing.T) {
	needed := "read ~/code/other/README.md | cat\nread /Applications/App3.app/Contents | agent\n"
	d := draft(t, Options{}, observed(apps(wide, "find")+needed))
	want := []string{"read ~/code/other/README.md", "read /Applications/App3.app/Contents"}
	if got := rulesOf(d.Rules); !slices.Equal(got, want) {
		t.Errorf("the draft has %q, want what other programs read: %q", got, want)
	}
	notes := strings.Join(noteItems(d.Notes, "A search of the disk"), "\n")
	if !strings.Contains(notes, fmt.Sprintf("find read %d places, such as /Applications/App0.app/Contents", wide-1)) {
		t.Errorf("the review notes say %q", notes)
	}
}

func TestSearchThatWasRefusedGetsNoSuggestion(t *testing.T) {
	trace := enforced(apps(wide, "grep | denied") + "read ~/code/other/README.md | cat | denied\n")
	adv, err := Suggest(document(t, "version: 0\nexec: {default: allow}"), inputs(trace), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := rulesOf(adv.Rules(false)); !slices.Equal(got, []string{"read ~/code/other/README.md"}) {
		t.Errorf("suggested %q", got)
	}
	if len(noteItems(adv.Notes, "A search of the disk")) != 1 {
		t.Errorf("no note on the search: %v", adv.Notes)
	}
}

func TestSearchPicksNoPreset(t *testing.T) {
	trace := observed(apps(wide, "find"))
	empty := resolved(t, "version: 0\nexec: {default: allow}", trace)
	known := map[string]*policy.Policy{"apps": resolved(t, "version: 0\nexec: {default: allow}\nfilesystem: {read: [/Applications/**]}", trace)}
	if fits, undecided := Fits([]Judged{{trace, empty, known}}, false); len(fits) != 0 || undecided != 0 {
		t.Errorf("a search picks %v and leaves %d undecided", fits, undecided)
	}
}

func TestWhatIsNotASearch(t *testing.T) {
	var libraries strings.Builder
	for i := range 2 * wide {
		fmt.Fprintf(&libraries, "read /opt/homebrew/Cellar/lib%d/1.0/lib/lib%d.dylib | node\n", i, i)
	}
	for name, lines := range map[string]string{
		"a program that loads many packages of one package manager": libraries.String(),
		"a program that looks into a few places":                    apps(wide-1, "agent"),
		"several programs that look into a few places each":         apps(wide-1, "cc") + "read /Library/A/b | ld\nread /Library/B/b | ld",
	} {
		trace := observed(lines)
		s := SearchOf(trace, resolved(t, "version: 0\nexec: {default: allow}", trace))
		if got := s.Programs(); len(got) != 0 {
			t.Errorf("%s: %v count as a search", name, got)
		}
	}
	// What a policy settles says nothing about the program.
	trace := observed(apps(2*wide, "find"))
	if got := SearchOf(trace, resolved(t, "version: 0\nexec: {default: allow}\nfilesystem: {read: [/Applications/**]}", trace)).Programs(); len(got) != 0 {
		t.Errorf("%v searched although the policy allows all of it", got)
	}
}
