package main

import (
	"cmp"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/analyze"
	"github.com/pogao/agent-sandbox/internal/eval"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

// partA prints the offline half of the exception experiment
// (docs/evaluation.md §10.4) as Markdown.
func partA(args []string) error {
	stdout := os.Stdout
	fs := flag.NewFlagSet("asbx-eval parta", flag.ExitOnError)
	matrix := fs.String("matrix", "eval/matrix/scripted.yaml", "matrix of the recordings")
	out := fs.String("out", "runs/corpus", "directory with the recordings")
	evalDir := fs.String("eval", "eval", "directory with projects and tasks, as for the run command")
	extends := fs.String("extends", "base", "presets every policy starts from; {agent} and {toolchain} are replaced")
	start := fs.String("start", "", "policy file every policy starts from, instead of presets")
	orders := fs.Int("orders", 200, "random task orders")
	fs.Parse(args)

	tasks, err := eval.LoadTasks(filepath.Join(*evalDir, "tasks"))
	if err != nil {
		return err
	}
	jobs, err := eval.LoadMatrix(*matrix, tasks)
	if err != nil {
		return err
	}
	recs, err := analyze.Load(*out, jobs)
	if err != nil {
		return err
	}
	groups := map[string][]analyze.Recording{}
	repeats := map[string]map[string][]analyze.Recording{}
	holes := 0
	for _, r := range recs {
		if r.Incomplete != "" {
			holes++
		}
		if r.Arm != "" || r.Mode != eval.Observe || strings.HasPrefix(r.Task, "p") {
			continue
		}
		g := r.Agent + " " + r.Project
		if r.Repeat == 1 {
			groups[g] = append(groups[g], r)
		}
		if repeats[g] == nil {
			repeats[g] = map[string][]analyze.Recording{}
		}
		repeats[g][r.Task] = append(repeats[g][r.Task], r)
	}
	fmt.Fprintf(stdout, "%d recordings, %d with holes in the record. Start: %s. %d random task orders.\n", len(recs), holes, cmp.Or(*start, *extends), *orders)

	for _, name := range slices.Sorted(maps.Keys(groups)) {
		group := groups[name]
		var doc *policy.Document
		if *start != "" {
			doc, err = policy.Loader{Presets: presets.FS}.Load(*start)
		} else {
			doc, err = analyze.Presets(presetsFor(*extends, group[0])...)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "\n## %s, %d tasks\n", name, len(group))
		for _, setting := range []string{"tight", "default", "loose"} {
			b, err := analyze.NewBench(setting, doc)
			if err != nil {
				return err
			}
			var same [][]analyze.Recording
			for _, runs := range repeats[name] {
				if len(runs) > 1 {
					same = append(same, runs)
				}
			}
			noise, noisy, err := b.Noise(same)
			if err != nil {
				return err
			}
			steps, err := b.Curve(group, *orders, 1)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "\n### %s; an identical rerun asks for %.2f new rules\n\n", setting, noise)
			fmt.Fprintln(stdout, "| task | new rules | orders that needed any | rules so far | lint errors | lint warnings | targets denied before |")
			fmt.Fprintln(stdout, "|---|---|---|---|---|---|---|")
			for _, s := range steps {
				fmt.Fprintf(stdout, "| %d | %.2f | %.0f%% | %.1f | %.2f | %.2f | %.2f%% |\n", s.Task, s.New, 100*s.Broke, s.Rules, s.Errors, s.Warnings, 100*s.MissShare)
			}
			late := map[string]float64{}
			for _, s := range steps[min(5, len(steps)):] {
				for k, v := range s.ByKind {
					late[k] += v
				}
			}
			var kinds []string
			for _, k := range slices.Sorted(maps.Keys(late)) {
				kinds = append(kinds, fmt.Sprintf("%s %.2f", k, late[k]))
			}
			fmt.Fprintf(stdout, "\nNew from the sixth task on, by kind: %s\n", strings.Join(kinds, "; "))
			if len(noisy) > 0 {
				fmt.Fprintf(stdout, "Asked for by identical reruns: %s\n", strings.Join(slices.Sorted(maps.Keys(noisy)), "; "))
			}
			if len(group) > 5 {
				misses, err := b.Unseen(group, 5, 50, 2)
				if err != nil {
					return err
				}
				var denied, targets, over int
				for _, m := range misses {
					denied, targets = denied+m.Denied, targets+m.Targets
					if m.Share() > 0.05 {
						over++
					}
				}
				fmt.Fprintf(stdout, "A policy from five tasks denies %.2f%% of the targets of an unseen one; %d of %d cases are above 5%%\n",
					100*analyze.Miss{Denied: denied, Targets: targets}.Share(), over, len(misses))
			}
			if setting != "default" {
				continue
			}
			reach, err := b.Reach(group)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "\nWhat each task alone asks for:\n\n")
			for _, r := range analyze.SortedRules(reach) {
				who := ""
				if len(reach[r]) < 3 {
					who = "  (" + strings.Join(reach[r], ", ") + ")"
				}
				fmt.Fprintf(stdout, "- %d/%d `%s`%s\n", len(reach[r]), len(group), r, who)
			}
			for _, other := range slices.Sorted(maps.Keys(groups)) {
				if other == name {
					continue
				}
				have, err := b.Grow(group)
				if err != nil {
					return err
				}
				var denied, targets, more int
				for _, r := range groups[other] {
					m, _, err := b.Miss(have, r)
					if err != nil {
						return err
					}
					add, err := b.Need(have, r)
					if err != nil {
						return err
					}
					denied, targets, more = denied+m.Denied, targets+m.Targets, more+len(add)
				}
				fmt.Fprintf(stdout, "\nThe final policy on %s: %.1f%% of targets denied, %.1f rules missing per task\n",
					other, 100*analyze.Miss{Denied: denied, Targets: targets}.Share(), float64(more)/float64(len(groups[other])))
			}
		}
	}
	return nil
}

func presetsFor(extends string, r analyze.Recording) []string {
	toolchain := map[string]string{"goapp": "go", "nodeapp": "node"}[r.Project]
	return strings.Split(strings.NewReplacer("{agent}", r.Agent, "{toolchain}", toolchain).Replace(extends), ",")
}
