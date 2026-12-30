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
	// Answers counts the accesses that this preset allows or denies, and that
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

type openEvent struct {
	event.Event
	in *Judged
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
	var open []openEvent
	names := map[string]bool{}
	for i := range runs {
		r := &runs[i]
		for name := range r.Presets {
			names[name] = true
		}
		search := SearchOf(r.Trace, r.Policy)
		for _, e := range r.Trace.Events() {
			if e.Verdict == event.Deny && !denied {
				continue
			}
			if d := policy.Decide(r.Policy, e); d.Allow || d.Reason != policy.ByDefault || e.RawOp == event.OpProxyPaid || search.Only(e) {
				continue
			}
			undecided++
			if _, local := loopbackPort(e.Target); !local { // any program may open a port; that tells nothing about it
				open = append(open, openEvent{e, r})
			}
		}
	}
	take := func(name string) (Fit, []openEvent) {
		f := Fit{Preset: name}
		var left []openEvent
		for _, o := range open {
			p := o.in.Presets[name]
			if p == nil {
				left = append(left, o)
				continue
			}
			if d := policy.Decide(p, o.Event); !d.Allow && d.Reason != policy.ByDeny {
				left = append(left, o)
				continue
			}
			if f.Answers++; len(f.Seen) < 3 {
				f.Seen = append(f.Seen, fmt.Sprintf("%s %s", o.Kind, o.in.Trace.Short(o.Target)))
			}
		}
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
