// Command asbx-eval runs the evaluation matrix (docs/evaluation.md §10).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/pogao/agent-sandbox/internal/eval"
)

const usage = `usage:
  asbx-eval list [-matrix FILE] [-only SUBSTR]
  asbx-eval run -matrix FILE -out DIR [-j N] [-free-j N] [-only SUBSTR] [-keep]
  asbx-eval status -matrix FILE -out DIR [-only SUBSTR]
  asbx-eval report -matrix FILE -out DIR [-only SUBSTR]
  asbx-eval parta [-matrix FILE] [-out DIR] [-eval DIR] [-extends PRESET,...] [-orders N]
  asbx-eval authors -agent NAME -project NAME -author accept-all|accept-needed -start FILE -out DIR
  asbx-eval ledger LEDGER...

list prints the tasks, or the cells of a matrix. run runs every cell that has no
result yet, so an interrupted batch continues where it stopped. status counts the
results and names each cell that did not pass. report prints means for each
agent, project, and arm, and lists what was denied. parta replays the recordings
offline and prints how many new rules each further task forces. authors plays an
author who extends a policy while the agent works through the tasks. ledger
prints an author's ledger with the reach and kind of each addition computed anew.`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err := command(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "asbx-eval:", err)
		os.Exit(1)
	}
}

func command(name string, args []string) error {
	switch name {
	case "parta":
		return partA(args)
	case "authors":
		return playAuthors(args)
	case "ledger":
		return judgeLedger(args)
	}
	fs := flag.NewFlagSet("asbx-eval "+name, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, usage); fs.PrintDefaults() }
	var r eval.Runner
	matrix := fs.String("matrix", "", "matrix file")
	only := fs.String("only", "", "only cells whose id contains this")
	fs.StringVar(&r.EvalDir, "eval", "eval", "directory with projects and tasks")
	fs.StringVar(&r.Out, "out", "", "directory for results and traces")
	fs.StringVar(&r.Root, "root", "/private/tmp/asbx-eval", "throwaway run directories")
	fs.StringVar(&r.Asbx, "asbx", "bin/asbx", "the asbx binary")
	fs.StringVar(&r.FakeAgent, "fakeagent", "bin/fakeagent", "the fake agent binary")
	fs.IntVar(&r.Jobs, "j", 4, "cells at once that call no hosted model")
	fs.IntVar(&r.FreeJobs, "free-j", 2, "cells at once that call a free hosted model")
	fs.IntVar(&r.Retries, "retries", 3, "further attempts when the provider is in trouble")
	fs.DurationVar(&r.Backoff, "backoff", 30*time.Second, "wait before the first retry; doubles each time")
	fs.BoolVar(&r.Keep, "keep", false, "keep the run directories")
	fs.Parse(args)
	r.Log = os.Stdout

	tasks, err := eval.LoadTasks(filepath.Join(r.EvalDir, "tasks"))
	if err != nil {
		return err
	}
	var jobs []eval.Job
	if *matrix != "" {
		all, err := eval.LoadMatrix(*matrix, tasks)
		if err != nil {
			return err
		}
		for _, j := range all {
			if strings.Contains(j.ID(), *only) {
				jobs = append(jobs, j)
			}
		}
	}
	switch name {
	case "list":
		if *matrix == "" {
			for _, t := range tasks {
				fmt.Printf("%-8s %-18s %-8s %3d steps, %s\n", t.Project, t.ID, t.Class, len(t.Script), t.Timeout)
			}
			return nil
		}
		for _, j := range jobs {
			fmt.Println(j.ID())
		}
		fmt.Println(len(jobs), "cells")
		return nil
	case "run", "status", "report":
		if *matrix == "" || r.Out == "" {
			return errors.New(name + " needs -matrix and -out")
		}
		if name == "status" {
			return status(r.Out, jobs)
		}
		if name == "report" {
			return report(r.Out, jobs)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		start := time.Now()
		err := r.Run(ctx, jobs)
		fmt.Printf("wall time %s\n", time.Since(start).Round(time.Second))
		return errors.Join(err, status(r.Out, jobs))
	}
	return fmt.Errorf("unknown command %q\n%s", name, usage)
}

func status(out string, jobs []eval.Job) error {
	count := map[string]int{}
	cost := 0.0
	for _, j := range jobs {
		res, ok, err := eval.ReadResult(out, j.ID())
		if err != nil {
			return fmt.Errorf("%s: %w", j.ID(), err)
		}
		if !ok {
			count["pending"]++
			continue
		}
		count[res.Status]++
		if res.Status != eval.NotRun && !res.Finished() {
			count["to record again"]++
		}
		if res.Cost != nil {
			cost += *res.Cost
		}
		if res.Status != eval.Pass {
			fmt.Printf("%-7s %s: %s\n", res.Status, res.ID, res.Reason)
		}
	}
	fmt.Printf("%d cells: %d pass, %d fail, %d not run, %d pending; %d to record again; reported cost %g\n",
		len(jobs), count[eval.Pass], count[eval.Fail], count[eval.NotRun], count["pending"], count["to record again"], cost)
	return nil
}
