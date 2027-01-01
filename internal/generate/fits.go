package generate

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// Fit is a preset that answers some of what a policy leaves undecided.
type Fit struct {
	Preset string
	// Answers counts the accesses that this preset decides, and that
	// the presets before it in the list do not.
	Answers int
	Seen    []string // the first of them
}

// Judged is a run, the policy it is judged by, and the presets it may take, each
// resolved for the directories of the run.
type Judged struct {
	Trace   *event.Trace
	Policy  *policy.Policy
	Presets map[string]*policy.Policy
}

// question is an access that nobody has decided, and the presets that would.
type question struct {
	text string
	by   []string
}

// Fits names the presets that would answer the undecided accesses of the runs,
// the most useful first, and says how many accesses are undecided. A program
// loads its files one after the other, so a denied run shows the first missing
// one only. A preset holds the rest.
//
// What a search of the disk came across counts for no preset.
//
// With denied, what was refused counts too. Leave it out when nobody will look
// at the choice before it is used: a refusal is a question for the author.
func Fits(runs []Judged, denied bool) (fits []Fit, undecided int) {
	var open []question
	names := map[string]bool{}
	for _, r := range runs {
		search := SearchOf(r.Trace)
		for _, e := range r.Trace.Events() {
			if e.Verdict == event.Deny && !denied {
				continue
			}
			reason := policy.Decide(r.Policy, e).Reason
			if reason != policy.ByDefault && reason != policy.ByGuard && reason != policy.NoVocabulary || e.RawOp == event.OpProxyPaid || search.Only(e) {
				continue
			}
			var by []string
			// Any program may open a port; that tells nothing about it.
			if _, local := loopbackPort(e.Target); !local {
				for name, p := range r.Presets {
					switch policy.Decide(p, e).Reason {
					case policy.ByAllow, policy.ByDeny, policy.NotNeeded:
						by = append(by, name)
						names[name] = true
					}
				}
			}
			if len(by) > 0 {
				open = append(open, question{fmt.Sprintf("%s %s", e.Kind, r.Trace.Short(e.Target)), by})
			}
			if len(by) > 0 || reason == policy.ByDefault {
				undecided++
			}
		}
	}
	take := func(name string) (Fit, []question) {
		f := Fit{Preset: name}
		left := slices.DeleteFunc(slices.Clone(open), func(q question) bool {
			answers := slices.Contains(q.by, name)
			if answers {
				if f.Answers++; len(f.Seen) < 3 {
					f.Seen = append(f.Seen, q.text)
				}
			}
			return answers
		})
		return f, left
	}
	// The other presets rely on base, so what base answers says nothing for them.
	if f, left := take("base"); f.Answers > 0 {
		fits, open = append(fits, f), left
	}
	for {
		best, rest := Fit{}, open
		for _, name := range slices.Sorted(maps.Keys(names)) {
			if f, left := take(name); f.Answers > best.Answers {
				best, rest = f, left
			}
		}
		if best.Answers == 0 {
			return fits, undecided
		}
		fits, open = append(fits, best), rest
	}
}

// Picked records in the draft that nobody but the tool chose these presets.
// Grants holds what each of them allows, for the author to see.
func (d *Draft) Picked(fits []Fit, grants map[string][]string) {
	d.picked = fits
	note := Note{Title: "Presets that asbx picked",
		Advice: "The recording used something that each of these covers. A preset grants more than the recording used: what it lets a run write and reach is listed here, and asbx policy show --resolved prints everything. To choose others, name them with --extends."}
	for _, f := range fits {
		item := fmt.Sprintf("%s: %s, such as %s.", f.Preset, plural(f.Answers, "distinct event"), strings.Join(f.Seen, ", "))
		if g := grants[f.Preset]; len(g) > 0 {
			item += " Grants " + strings.Join(g, ", ")
		}
		note.Items = append(note.Items, item)
	}
	if len(fits) > 0 {
		d.Notes = append([]Note{note}, d.Notes...)
	}
}
