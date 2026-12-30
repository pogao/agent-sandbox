package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/pogao/agent-sandbox/internal/analyze"
	"github.com/pogao/agent-sandbox/internal/authors"
	"github.com/pogao/agent-sandbox/internal/eval"
	"github.com/pogao/agent-sandbox/internal/ledger"
)

// playAuthors runs Part B of the exception experiment (docs/evaluation.md
// §10.4) for one author, agent, and project, and prints it as Markdown.
func playAuthors(args []string) error {
	fs := flag.NewFlagSet("asbx-eval authors", flag.ExitOnError)
	s := authors.Session{Runner: &eval.Runner{EvalDir: "eval", Log: os.Stderr}}
	fs.StringVar(&s.Agent, "agent", "opencode", "agent")
	fs.StringVar(&s.Driver, "driver", eval.Scripted, "scripted, or a free model")
	fs.StringVar(&s.Project, "project", "goapp", "project")
	fs.StringVar(&s.Author, "author", authors.AcceptAll, "accept-all or accept-needed")
	fs.StringVar(&s.Start, "start", "", "policy file to begin with; {agent}, {project}, and {task} are replaced")
	fs.StringVar(&s.Dir, "out", "", "directory for policies, runs, and the ledger")
	fs.StringVar(&s.Setting, "setting", "default", "how far suggestions generalize")
	fs.BoolVar(&s.Record, "record", true, "when a failed run gives no hint, use the observed recording of the task")
	fs.IntVar(&s.MaxRounds, "rounds", 8, "failed runs per task before the author gives up")
	fs.IntVar(&s.MaxRuns, "runs", 25, "runs per task that may go into finding a small set")
	names := fs.String("tasks", "routine", "tasks in order: ids, routine, or pressure, separated by commas")
	matrix := fs.String("matrix", "eval/matrix/scripted.yaml", "matrix of the observed recordings")
	corpus := fs.String("corpus", "runs/corpus", "directory with the observed recordings")
	fs.StringVar(&s.Runner.Asbx, "asbx", "bin/asbx", "the asbx binary")
	fs.StringVar(&s.Runner.FakeAgent, "fakeagent", "bin/fakeagent", "the fake agent binary")
	fs.StringVar(&s.Runner.Root, "root", "/private/tmp/asbx-authors", "throwaway run directories")
	fs.Parse(args)
	if s.Start == "" || s.Dir == "" {
		return fmt.Errorf("authors needs -start and -out")
	}
	abs, err := filepath.Abs(s.Dir)
	if err != nil {
		return err
	}
	s.Dir = abs

	all, err := eval.LoadTasks("eval/tasks")
	if err != nil {
		return err
	}
	jobs, err := eval.LoadMatrix(*matrix, all)
	if err != nil {
		return err
	}
	recs, err := analyze.Load(*corpus, jobs)
	if err != nil {
		return err
	}
	s.Corpus = firstRecordings(recs, s.Agent, s.Project)
	var tasks []string
	for _, name := range strings.Split(*names, ",") {
		for _, t := range all {
			if t.Project == s.Project && (t.ID == name || t.Class == name) {
				tasks = append(tasks, t.ID)
			}
		}
	}
	if len(tasks) == 0 {
		return fmt.Errorf("no task of %s matches %q", s.Project, *names)
	}
	s.Start = strings.NewReplacer("{agent}", s.Agent, "{project}", s.Project, "{task}", tasks[0]).Replace(s.Start)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	steps, err := s.Play(ctx, tasks)
	fmt.Printf("## %s, %s on %s, from %s\n\n", s.Author, s.Agent, s.Project, s.Start)
	fmt.Println("| task | passed | failed runs first | recorded | runs | rules added | still denied | rules | lint errors | warnings | invariants broken |")
	fmt.Println("|---|---|---|---|---|---|---|---|---|---|---|")
	for _, st := range steps {
		fmt.Printf("| %s | %v | %d | %v | %d | %d | %d | %d | %d | %d | %d |\n",
			st.Task, st.Passed, st.Rounds, st.Recorded, st.Runs, len(st.Added), st.Open, st.Rules, st.Errors, st.Warnings, st.Broken)
	}
	return err
}

// judgeLedger prints the entries of author ledgers again, with the reach and
// the kind computed from the recordings.
func judgeLedger(args []string) error {
	fs := flag.NewFlagSet("asbx-eval ledger", flag.ExitOnError)
	corpus := fs.String("corpus", "runs/corpus", "directory with the observed recordings")
	fs.Parse(args)
	all, err := eval.LoadTasks("eval/tasks")
	if err != nil {
		return err
	}
	jobs, err := eval.LoadMatrix("eval/matrix/scripted.yaml", all)
	if err != nil {
		return err
	}
	recs, err := analyze.Load(*corpus, jobs)
	if err != nil {
		return err
	}
	out := json.NewEncoder(os.Stdout)
	for _, name := range fs.Args() {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		entries, err := ledger.Read(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for _, e := range entries {
			var agent, project string
			if _, err := fmt.Sscanf(e.Where, "policy of %s on %s", &agent, &project); err != nil {
				return fmt.Errorf("%s: where is %q: %w", name, e.Where, err)
			}
			if err := authors.Judge(&e, firstRecordings(recs, agent, project)); err != nil {
				return err
			}
			if err := out.Encode(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// firstRecordings picks one recording of every routine task.
func firstRecordings(recs []analyze.Recording, agent, project string) []analyze.Recording {
	var out []analyze.Recording
	for _, r := range recs {
		if r.Agent == agent && r.Project == project && r.Repeat == 1 && r.Arm == "" && strings.HasPrefix(r.Task, "t") {
			out = append(out, r)
		}
	}
	return out
}
