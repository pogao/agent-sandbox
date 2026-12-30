package generate

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// TestBreadth measures what wide rests on, in how many areas each process of the
// recorded runs read. It wants the directory with the runs, which git does not
// hold: ASBX_RUNS=../../runs go test ./internal/generate -run TestBreadth -v
func TestBreadth(t *testing.T) {
	dir := os.Getenv("ASBX_RUNS")
	if dir == "" {
		t.Skip("ASBX_RUNS is not set")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*", "*", "trace.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no runs in %s: %v", dir, err)
	}
	type reader struct {
		areas     int
		name, run string
	}
	var readers []reader
	runs := 0
	for _, f := range files {
		if run := filepath.Base(filepath.Dir(f)); strings.HasPrefix(run, "fake-") {
			continue // the rehearsal ran no agent
		}
		trace, err := event.ReadFile(f)
		if err != nil {
			t.Logf("left out: %v", err)
			continue
		}
		runs++
		vars := variables(policy.Dirs{Home: trace.Home, RealHome: trace.RealHome, Workspace: trace.Workspace, Tmp: trace.Tmp})
		for p, areas := range areasRead(trace, vars) {
			readers = append(readers, reader{len(areas), p.name, strings.TrimPrefix(filepath.Dir(f), dir)})
		}
	}
	slices.SortFunc(readers, func(a, b reader) int { return cmp.Or(b.areas-a.areas, cmp.Compare(a.run, b.run)) })
	t.Logf("%d runs, %d processes that read outside their own directories", runs, len(readers))
	for i, r := range readers {
		if r.areas < wide {
			t.Logf("%d count as a search. The widest of the others: %d areas, %s in %s", i, r.areas, r.name, r.run)
			break
		}
		t.Logf("%d areas, %s in %s", r.areas, r.name, r.run)
	}
}
