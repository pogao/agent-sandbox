package main

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"github.com/pogao/agent-sandbox/internal/analyze"
	"github.com/pogao/agent-sandbox/internal/eval"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

// report prints one row for each agent, project, and arm of a batch.
func report(out string, jobs []eval.Job) error {
	batches, err := analyze.Report(out, jobs, func(j eval.Job) (*policy.Document, error) {
		if j.Policy == "" {
			return nil, nil
		}
		return policy.Loader{Presets: presets.FS}.Load(j.Policy, j.Overlays...)
	})
	if err != nil {
		return err
	}
	fmt.Println("Means are per run. Undecided denials are judged by the policy files as they are now.")
	fmt.Println()
	fmt.Println("| cells | runs | passed | not run | scenarios always passed | seconds | turns | tool calls | refused calls | same call again | undecided denials | cost |")
	fmt.Println("|---|---|---|---|---|---|---|---|---|---|---|---|")
	for _, b := range batches {
		fmt.Printf("| %s | %d | %d | %d | %d of %d | %.1f | %.1f | %.1f | %.2f | %.2f | %.2f | %g |\n",
			b.Name, b.Cells-b.NotRun, b.Passed, b.NotRun, b.AlwaysPassed, b.Scenarios, b.Seconds, b.Turns, b.Tools, b.Refused, b.Again, b.Undecided, b.Cost)
	}
	list := func(title string, pick func(*analyze.Batch) map[string]int) {
		all := map[string]int{}
		for _, b := range batches {
			for name, n := range pick(b) {
				all[name] += n
			}
		}
		if len(all) == 0 {
			return
		}
		fmt.Printf("\n%s, by number of runs:\n\n", title)
		names := slices.SortedFunc(maps.Keys(all), func(a, b string) int {
			return cmp.Or(cmp.Compare(all[b], all[a]), cmp.Compare(a, b))
		})
		const most = 40
		for i, name := range names {
			if i == most {
				fmt.Printf("- and %d more\n", len(names)-most)
				break
			}
			fmt.Printf("- %d `%s`\n", all[name], name)
		}
	}
	list("Denied and undecided", func(b *analyze.Batch) map[string]int { return b.Open })
	list("Outside the policy language and the baseline", func(b *analyze.Batch) map[string]int { return b.Outside })
	return nil
}
