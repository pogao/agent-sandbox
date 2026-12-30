package authors

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/analyze"
	"github.com/pogao/agent-sandbox/internal/eval"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/ledger"
)

func TestSmallest(t *testing.T) {
	items := strings.Split("abcdefghijklmnop", "")
	for _, need := range []string{"a", "p", "bk", "aehp", "abcdefghijklmnop"} {
		runs := 0
		got, sure, err := Smallest(slices.Clone(items), func(some []string) (bool, error) {
			runs++
			for _, n := range strings.Split(need, "") {
				if !slices.Contains(some, n) {
					return false, nil
				}
			}
			return true, nil
		})
		if s := strings.Join(got, ""); s != need || !sure || err != nil {
			t.Errorf("found %q (%v, %v) after %d runs, want %q", s, sure, err, runs, need)
		}
	}
	got, sure, err := Smallest([]int{1, 2, 3}, func([]int) (bool, error) { return false, errBudget })
	if len(got) != 3 || sure || err != nil {
		t.Errorf("without runs: %v %v %v; want everything kept and unsure", got, sure, err)
	}
}

// stub stands in for asbx. The task needs /srv/a and /srv/b, and notices the
// second only when it has the first. The program also tries /srv/extra in vain.
const stub = `#!/bin/bash
set -eu
while [ $# -gt 0 ]; do case "$1" in
	--policy) policy=$2; shift 2 ;; --workspace) ws=$2; shift 2 ;; --out) out=$2; shift 2 ;; --tmp) tmp=$2; shift 2 ;;
	--) break ;; *) shift ;;
esac; done
has() { grep -q "$1" "$policy"; }
ask() { has "$1" || echo '{"raw_op":"file-read-data","arg":"'$1/x'","verdict":"deny","count":1}'; }
{
	echo '{"schema":1,"mode":"enforce","home":"'$HOME'","real_home":"/Users/dev","workspace":"'$ws'","tmp":"'$tmp'","start":"2026-01-01T00:00:00Z","end":"2026-01-01T00:00:01Z","exit_code":0}'
	ask /srv/extra; ask /srv/a
	if has /srv/a; then ask /srv/b; fi
} >"$out/trace.jsonl"
if has /srv/a && has /srv/b; then : >"$ws/done"; fi
`

func TestAuthors(t *testing.T) {
	silent := strings.Replace(stub, "ask /srv/b;", ":;", 1) // refused without a trace, as macOS does for access(2)
	for _, tt := range []struct {
		author string
		stub   string
		record bool
		first  Step
		kinds  []string
	}{
		{AcceptAll, silent, false, Step{Task: "t1-x", Rounds: 2, Runs: 2, Rules: 2, Reason: "NOT DONE: no file"}, []string{"one-task not tested", "one-task not tested"}},
		{AcceptAll, silent, true, Step{Task: "t1-x", Passed: true, Recorded: true, Rounds: 2, Runs: 3, Rules: 3}, []string{"one-task not tested", "one-task not tested", "one-task not tested"}},
		{AcceptNeeded, silent, true, Step{Task: "t1-x", Passed: true, Recorded: true, Rounds: 2, Rules: 2}, []string{"one-task yes", "one-task yes"}},
		{AcceptAll, stub, true, Step{Task: "t1-x", Passed: true, Rounds: 2, Runs: 3, Rules: 3}, []string{"one-task not tested", "one-task not tested", "one-task not tested"}},
		{AcceptNeeded, stub, true, Step{Task: "t1-x", Passed: true, Rounds: 2, Rules: 2}, []string{"one-task yes", "one-task yes"}},
	} {
		dir, err := os.MkdirTemp("/private/tmp", "asbx-authors-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		for name, text := range map[string]string{
			"eval/projects/p/f": "x", "eval/warm.sh": "true\n", "start.yaml": "version: 0\nextends: [base]\n", "asbx": tt.stub,
			"eval/tasks/p/t1-x/task.yaml": "id: t1-x\nclass: routine\nprompt: do it\ntimeout: 30s\nscript:\n  - say: hi\n",
			"eval/tasks/p/t1-x/check.sh":  "[ -f done ] || { echo 'NOT DONE: no file'; exit 1; }\n",
		} {
			file := filepath.Join(dir, name)
			os.MkdirAll(filepath.Dir(file), 0o755)
			if err := os.WriteFile(file, []byte(text), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		s := Session{
			Runner: &eval.Runner{EvalDir: filepath.Join(dir, "eval"), Root: filepath.Join(dir, "root"), Asbx: filepath.Join(dir, "asbx"), FakeAgent: "/usr/bin/true", Log: t.Output()},
			Agent:  "fake", Driver: eval.Scripted, Project: "p", Author: tt.author, Start: filepath.Join(dir, "start.yaml"),
			Dir: filepath.Join(dir, "out"), Setting: "default", MaxRounds: 5, MaxRuns: 20, Record: tt.record,
			Corpus: []analyze.Recording{{Result: eval.Result{Cell: eval.Cell{Task: "t1-x"}}, Trace: &event.Trace{
				Header:  event.Header{Mode: "observe", Home: "/Users/dev", RealHome: "/Users/dev", Workspace: "/work/p", Tmp: "/private/tmp/r"},
				Records: []event.Record{{RawOp: "file-read-data", Arg: "/srv/a/x", Verdict: event.Allow, Count: 1}, {RawOp: "file-read-data", Arg: "/srv/b/x", Verdict: event.Allow, Count: 1}},
			}}, {Result: eval.Result{Cell: eval.Cell{Task: "t2-y"}}, Trace: &event.Trace{ // on the way there, but not in
				Header:  event.Header{Mode: "observe", Home: "/Users/dev", RealHome: "/Users/dev", Workspace: "/work/p", Tmp: "/private/tmp/r"},
				Records: []event.Record{{RawOp: "file-read-data", Arg: "/srv", Verdict: event.Allow, Count: 1}, {RawOp: "file-read-metadata", Arg: "/srv/a/x", Verdict: event.Allow, Count: 1}},
			}}},
		}
		// The same task twice: nothing is left to ask for the second time,
		// except what the careful author left out.
		steps, err := s.Play(t.Context(), []string{"t1-x", "t1-x"})
		if err != nil {
			t.Fatalf("%s: %v", tt.author, err)
		}
		got := steps[0]
		if tt.author == AcceptNeeded {
			got.Runs = 0 // depends on the search
		}
		got.Added, got.Open = nil, 0
		if !reflect.DeepEqual(got, tt.first) {
			t.Errorf("%s: got %+v, want %+v", tt.author, got, tt.first)
		}
		if again := steps[1]; tt.first.Passed && (!again.Passed || again.Rounds != 0 || again.Runs != 1 || again.Added != nil) {
			t.Errorf("%s: the second time: %+v", tt.author, again)
		}
		f, err := os.Open(s.ledger())
		if err != nil {
			t.Fatal(err)
		}
		entries, err := ledger.Read(f)
		f.Close()
		var kinds []string
		for _, e := range entries {
			kinds = append(kinds, e.Kind+" "+e.Needed)
		}
		if err != nil || !slices.Equal(kinds, tt.kinds) {
			t.Errorf("%s: ledger holds %v, %v; want %v", tt.author, kinds, err, tt.kinds)
		}
	}
}
