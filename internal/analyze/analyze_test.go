package analyze

import (
	"math"
	"testing"

	"github.com/pogao/agent-sandbox/internal/eval"
	"github.com/pogao/agent-sandbox/internal/event"
)

// recording is a run that read the given files.
func recording(task string, repeat int, paths ...string) Recording {
	t := &event.Trace{Header: event.Header{Mode: "observe", Home: "/Users/dev", RealHome: "/Users/dev", Workspace: "/work/app", Tmp: "/private/tmp/run"}}
	for _, p := range paths {
		t.Records = append(t.Records, event.Record{RawOp: "file-read-data", Arg: p, Verdict: event.Allow, Count: 1})
	}
	c := eval.Cell{Agent: "opencode", Driver: eval.Scripted, Project: "goapp", Task: task, Mode: eval.Observe, Repeat: repeat}
	return Recording{eval.Result{ID: c.ID(), Cell: c, Status: eval.Pass}, t}
}

func bench(t *testing.T) *Bench {
	t.Helper()
	base, err := Presets("base")
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBench("tight", base)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCurve(t *testing.T) {
	recs := []Recording{
		recording("t1", 1, "/Users/dev/.common", "/work/app/a"),
		recording("t2", 1, "/Users/dev/.common", "/work/app/a", "/Users/dev/.only-t2"),
		recording("t3", 1, "/Users/dev/.common", "/work/app/a"),
	}
	steps, err := bench(t).Curve(recs, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	// The first task asks for .common and the workspace, and t2 for one more
	// wherever it comes: a third of the orders at each step.
	for i, want := range []float64{2 + 1.0/3, 1.0 / 3, 1.0 / 3} {
		if math.Abs(steps[i].New-want) > 0.1 {
			t.Errorf("task %d asks for %.2f new rules, want about %.2f", i+1, steps[i].New, want)
		}
	}
	if last := steps[2]; last.Rules != 3 || last.ByKind["home: settings and state"] != last.New {
		t.Errorf("at the end: %+v", last)
	}
}

func TestNoiseAndMiss(t *testing.T) {
	b := bench(t)
	first, again := recording("t1", 1, "/Users/dev/.a"), recording("t1", 2, "/Users/dev/.a", "/Users/dev/.b")
	mean, rules, err := b.Noise([][]Recording{{first, again}})
	if err != nil || mean != 0.5 || rules["filesystem.read ~/.b"] != 1 {
		t.Errorf("noise = %v %v, %v; want .b in one direction and nothing in the other", mean, rules, err)
	}
	have, err := b.Need(nil, first)
	if err != nil {
		t.Fatal(err)
	}
	if m, _, err := b.Miss(have, again); err != nil || m != (Miss{Denied: 1, Targets: 2}) {
		t.Errorf("miss = %+v, %v; want 1 of 2", m, err)
	}
}
