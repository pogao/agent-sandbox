package generate

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// letters makes names that differ in more than their numbers.
func letters(i int) string { return string(rune('A'+i/26)) + string(rune('a'+i%26)) }

// apps lets a program look into n applications.
func apps(n int, rest string) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "read /Applications/App%s.app/Contents | %s\n", letters(i), rest)
	}
	return b.String()
}

// byProcess gives the records of a program after the first n another process.
func byProcess(t *event.Trace, program string, n int) *event.Trace {
	for i := range t.Records {
		if r := &t.Records[i]; r.Proc == program {
			if n--; n < 0 {
				r.PID = 2
			}
		}
	}
	return t
}

func TestSearchOfTheDiskIsNoReasonForARule(t *testing.T) {
	needed := "read ~/code/other/README.md | cat\nread /Applications/AppAd.app/Contents | agent\n"
	d := draft(t, Options{}, observed(apps(wide, "find")+"read ~/.toolrc | find\n"+needed))
	want := []string{"read ~/code/other/README.md", "read /Applications/AppAd.app/Contents"}
	if got := rulesOf(d.Rules); !slices.Equal(got, want) {
		t.Errorf("the draft has %q, want what other programs read: %q", got, want)
	}
	notes := strings.Join(noteItems(d.Notes, "A search of the disk"), "\n")
	if !strings.HasPrefix(notes, fmt.Sprintf("find in %d places: ~/.toolrc, /Applications/AppAa.app, ", wide)) {
		t.Errorf("the review notes say %q", notes)
	}
}

func TestSearchThatWasRefusedGetsNoSuggestion(t *testing.T) {
	trace := enforced(apps(wide, "grep | denied") + "read ~/code/other/README.md | cat | denied\n")
	for name, policy := range map[string]string{
		"nothing allowed":              "version: 0\nexec: {default: allow}",
		"a part of the search allowed": "version: 0\nexec: {default: allow}\nfilesystem: {read: [/Applications/AppB*/**]}",
	} {
		adv, err := Suggest(document(t, policy), inputs(trace), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if got := rulesOf(adv.Rules(false)); !slices.Equal(got, []string{"read ~/code/other/README.md"}) {
			t.Errorf("%s: suggested %q", name, got)
		}
		if len(noteItems(adv.Notes, "A search of the disk")) != 1 {
			t.Errorf("%s: no note on the search: %v", name, adv.Notes)
		}
	}
}

// A rule never opens all of /private/tmp, so each entry would be its own
// question, also where the names are random from the first letter.
func TestSearchOfTheTempDirectoryIsASearch(t *testing.T) {
	for _, name := range []func(int) string{
		func(i int) string { return "job" + letters(i) + "-of-another-program" },
		func(i int) string { return fmt.Sprintf("%08x-d0aa-42b7-b91c-b4e70a34e30b", 0x8bf29840+i) },
	} {
		var b strings.Builder
		for i := range wide {
			fmt.Fprintf(&b, "read /private/tmp/%s | find | denied\n", name(i))
		}
		adv, err := Suggest(document(t, "version: 0\nexec: {default: allow}"), inputs(enforced(b.String())), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if got := rulesOf(adv.Rules(false)); len(got) != 0 {
			t.Errorf("entries such as %s: suggested %q", name(0), got)
		}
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
	var numbered, data strings.Builder
	for i := range 2 * wide {
		fmt.Fprintf(&libraries, "read /opt/homebrew/Cellar/lib%s/1.0/lib/lib.dylib | node\n", letters(i))
		fmt.Fprintf(&numbered, "read /private/tmp/job-%d.json | node\n", i)
		fmt.Fprintf(&data, "read ~/photos/%s.jpg | node\n", letters(i))
	}
	for name, trace := range map[string]*event.Trace{
		"many packages of one package manager": observed(libraries.String()),
		"many files with a number in the name": observed(numbered.String()),
		"many files of one directory":          observed(data.String()),
		"a few places":                         observed(apps(wide-1, "agent")),
		"a few places each by two programs":    observed(apps(wide-1, "cc") + "read /Library/A/b | ld\nread /Library/B/b | ld"),
		"a few places each by two processes":   byProcess(observed(apps(wide+10, "python3")), "python3", wide/2),
	} {
		if got := SearchOf(trace).Programs; len(got) != 0 {
			t.Errorf("%s: %v count as a search", name, got)
		}
	}
}

func TestSearchDoesNotSpeakForOtherProcesses(t *testing.T) {
	trace := byProcess(observed(apps(wide, "python3")+"read ~/data/model.bin | python3"), "python3", wide)
	if got := rulesOf(draft(t, Options{}, trace).Rules); !slices.Equal(got, []string{"read ~/data/model.bin"}) {
		t.Errorf("the draft has %q, want what the second process read", got)
	}
}
