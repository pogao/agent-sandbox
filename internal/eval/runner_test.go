package eval

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pogao/agent-sandbox/internal/event"
)

// newBench makes a tiny evaluation: one project, and tasks t1 to t3 that are
// done when the workspace holds a file named "done". Every agent is a shell
// script, and asbx is the stub.
func newBench(t *testing.T, agent string) *Runner {
	t.Helper()
	r := newRunner(t)
	r.EvalDir = filepath.Join(r.Root, "_eval")
	write := func(name, text string) {
		path := filepath.Join(r.EvalDir, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("projects/p/README.md", "a project\n")
	write("warm.sh", "true\n")
	for i := range 3 {
		dir := fmt.Sprintf("tasks/p/t%d-x/", i+1)
		write(dir+"task.yaml", fmt.Sprintf("id: t%d-x\nclass: routine\nprompt: do it\ntimeout: 30s\nscript:\n  - say: hi\n", i+1))
		write(dir+"check.sh", "[ -f done ] || { echo 'NOT DONE: no file'; exit 1; }\n")
	}
	write("agent", "#!/bin/sh\nruns="+r.EvalDir+"/runs\ncell=$(basename \"$(dirname \"$PWD\")\")\necho \"$cell\" >>\"$runs\"\n"+agent+"\n")
	stub, err := filepath.Abs("testdata/stub-asbx")
	if err != nil {
		t.Fatal(err)
	}
	r.Asbx, r.FakeAgent = stub, filepath.Join(r.EvalDir, "agent")
	r.Jobs, r.FreeJobs, r.Backoff = 1, 1, time.Millisecond
	return r
}

// realAgent makes prepare start the bench's agent for real cells too.
func realAgent(t *testing.T, r *Runner) {
	old := prepare
	t.Cleanup(func() { prepare = old })
	prepare = func(run AgentRun) (*AgentCommand, error) {
		return &AgentCommand{Argv: []string{r.FakeAgent, "--model", run.Driver.Model}}, nil
	}
}

func benchJobs(agent, driver string, tasks ...int) []Job {
	var jobs []Job
	for _, n := range tasks {
		jobs = append(jobs, Job{Cell: Cell{Agent: agent, Driver: driver, Project: "p", Task: fmt.Sprintf("t%d-x", n), Mode: Observe, Repeat: 1}})
	}
	return jobs
}

func result(t *testing.T, r *Runner, j Job) Result {
	t.Helper()
	res, ok, err := ReadResult(r.Out, j.ID())
	if err != nil || !ok {
		t.Fatalf("%s: no result (%v)", j.ID(), err)
	}
	return res
}

func starts(r *Runner, j Job) int {
	return strings.Count(read(filepath.Join(r.EvalDir, "runs")), j.ID()+"\n")
}

const freeDriver = "opencode/tiny-free"

func TestRunnerStoresResultsAndSkipsFinishedCells(t *testing.T) {
	r := newBench(t, `case $cell in *t2*) exit 3 ;; esac; touch done; env >"$runs.env"`)
	t.Setenv("OPENAI_API_KEY", "leak")
	jobs := benchJobs("fake", Scripted, 1, 2)
	for range 2 {
		if err := r.Run(t.Context(), jobs); err != nil {
			t.Fatal(err)
		}
	}
	pass, fail := result(t, r, jobs[0]), result(t, r, jobs[1])
	if pass.Status != Pass || pass.CheckExit != 0 || pass.Attempts != 1 || pass.Task != "t1-x" {
		t.Errorf("t1: %+v", pass)
	}
	if fail.Status != Fail || fail.AgentExit != 3 || fail.Reason != "NOT DONE: no file" {
		t.Errorf("t2: %+v", fail)
	}
	trace, err := event.ReadFile(filepath.Join(r.Out, pass.Trace))
	if err != nil {
		t.Fatal(err)
	}
	if trace.Labels["task"] != "t1-x" || trace.Labels["repeat"] != "1" || trace.Agent != "fake" ||
		trace.Home != filepath.Join(r.Root, jobs[0].ID(), "home") {
		t.Errorf("trace header: %+v", trace.Header)
	}
	if starts(r, jobs[0]) != 1 || starts(r, jobs[1]) != 1 {
		t.Error("a finished cell ran again")
	}
	if _, err := os.Stat(filepath.Join(r.Root, jobs[0].ID())); err == nil {
		t.Error("the run directory is still there")
	}
	env := read(filepath.Join(r.EvalDir, "runs.env"))
	if strings.Contains(env, "leak") || !strings.Contains(env, "HOME="+r.Root) {
		t.Errorf("the environment was not built from scratch:\n%s", env)
	}
}

// The runner is killed outright while t2 runs. The next one must keep t1, stop
// what is left of t2, and run t2 and t3.
func TestRunnerResumesAfterKill(t *testing.T) {
	if root := os.Getenv("ASBX_EVAL_KILLED"); root != "" {
		stub, _ := filepath.Abs("testdata/stub-asbx")
		r := &Runner{EvalDir: root + "/_eval", Out: root + "/_out", Root: root, Asbx: stub, FakeAgent: root + "/_eval/agent", Jobs: 1}
		r.Run(context.Background(), benchJobs("fake", Scripted, 1, 2, 3))
		return
	}
	r := newBench(t, `case $cell in *t2*) if [ $(grep -c t2 "$runs") = 1 ]; then echo $$ >"$runs.pid"; exec sleep 30; fi ;; esac; touch done`)
	jobs := benchJobs("fake", Scripted, 1, 2, 3)

	first := exec.Command(os.Args[0], "-test.run=^TestRunnerResumesAfterKill$")
	first.Env = append(os.Environ(), "ASBX_EVAL_KILLED="+r.Root)
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	pid := filepath.Join(r.EvalDir, "runs.pid")
	for deadline := time.Now().Add(20 * time.Second); read(pid) == ""; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			first.Process.Kill()
			t.Fatal("t2 never started")
		}
	}
	first.Process.Kill()
	first.Wait()
	if _, ok, _ := ReadResult(r.Out, jobs[1].ID()); ok {
		t.Fatal("the unfinished cell has a result")
	}

	if err := r.Run(t.Context(), jobs); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{1, 2, 1} {
		if got := starts(r, jobs[i]); got != want {
			t.Errorf("%s started %d times, want %d", jobs[i].Task, got, want)
		}
		if res := result(t, r, jobs[i]); res.Status != Pass {
			t.Errorf("%+v", res)
		}
	}
	var orphan int
	fmt.Sscan(read(pid), &orphan)
	if orphan == 0 || syscall.Kill(orphan, 0) == nil {
		t.Errorf("the first t2 (pid %d) is still running", orphan)
	}
}

func TestRunnerRefusesBeforeStartingAnything(t *testing.T) {
	r := newBench(t, "touch done")
	realAgent(t, r)
	jobs := append(benchJobs("fake", Scripted, 1), benchJobs("claude", freeDriver, 2)...)
	if err := r.Run(t.Context(), jobs); err == nil || !strings.Contains(err.Error(), "scripted model") {
		t.Errorf("Run = %v, want a refusal", err)
	}
	if n := starts(r, jobs[0]); n != 0 {
		t.Error("another cell started before the refusal")
	}
}

func TestRunnerRefusesACommandWithoutItsModel(t *testing.T) {
	r := newBench(t, "touch done")
	realAgent(t, r)
	prepare = func(AgentRun) (*AgentCommand, error) { return &AgentCommand{Argv: []string{r.FakeAgent}}, nil }
	jobs := benchJobs("opencode", freeDriver, 1, 2)
	if err := r.Run(t.Context(), jobs); err == nil || !strings.Contains(err.Error(), "cost guard") {
		t.Errorf("Run = %v, want a refusal", err)
	}
	if starts(r, jobs[0])+starts(r, jobs[1]) != 0 {
		t.Error("the agent started")
	}
}

func TestRunnerStopsWhenARunCostsMoney(t *testing.T) {
	r := newBench(t, `touch done; echo '{"type":"step_finish","part":{"cost":0.02}}'`)
	realAgent(t, r)
	jobs := benchJobs("opencode", freeDriver, 1, 2, 3)
	if err := r.Run(t.Context(), jobs); err == nil || !strings.Contains(err.Error(), "0.02") {
		t.Fatalf("Run = %v, want it to stop", err)
	}
	if starts(r, jobs[0]) != 1 || starts(r, jobs[1])+starts(r, jobs[2]) != 0 {
		t.Error("the batch went on")
	}
	if res := result(t, r, jobs[0]); res.Cost == nil || *res.Cost != 0.02 {
		t.Errorf("the cost is not on record: %+v", res)
	}
	if err := r.Run(t.Context(), jobs); err == nil || !strings.Contains(err.Error(), "STOPPED") {
		t.Errorf("resuming: %v, want a refusal", err)
	}
	if starts(r, jobs[1]) != 0 {
		t.Error("resuming started a cell")
	}
}

func TestRunnerRetriesProviderTrouble(t *testing.T) {
	const limited = `echo '{"type":"error","error":{"name":"APIError","data":{"statusCode":429}}}'; exit 1`
	r := newBench(t, `if [ $(grep -c "$cell" "$runs") -lt 3 ] || [ "${cell#*t2}" != "$cell" ]; then `+limited+`; fi
touch done; echo '{"type":"step_finish","part":{"cost":0}}'`)
	realAgent(t, r)
	r.Retries = 2
	jobs := benchJobs("opencode", freeDriver, 1, 2)
	if err := r.Run(t.Context(), jobs); err != nil {
		t.Fatal(err)
	}
	if res := result(t, r, jobs[0]); res.Status != Pass || res.Attempts != 3 {
		t.Errorf("t1: %+v, want a pass on the third attempt", res)
	}
	if res := result(t, r, jobs[1]); res.Status != NotRun || res.Attempts != 3 || !strings.Contains(res.Reason, "rate limited") {
		t.Errorf("t2: %+v, want not-run after three attempts", res)
	}
	if err := r.Run(t.Context(), jobs); err != nil {
		t.Fatal(err)
	}
	if starts(r, jobs[0]) != 3 || starts(r, jobs[1]) != 6 {
		t.Error("the next batch must retry the cell that did not run, and only that one")
	}
}

func TestRunnerTimeout(t *testing.T) {
	r := newBench(t, `case $cell in *t2*) echo '{"type":"tool_use","part":{"type":"tool"}}' ;; esac; sleep 60`)
	realAgent(t, r)
	for i := range 2 {
		file := filepath.Join(r.EvalDir, fmt.Sprintf("tasks/p/t%d-x/task.yaml", i+1))
		os.WriteFile(file, []byte(strings.Replace(read(file), "30s", "300ms", 1)), 0o644)
	}
	jobs := append(benchJobs("opencode", freeDriver, 1, 2), benchJobs("fake", Scripted, 1)...)
	if err := r.Run(t.Context(), jobs); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{NotRun, Fail, Fail} {
		if res := result(t, r, jobs[i]); res.Status != want || !res.TimedOut || res.Seconds > 10 {
			t.Errorf("%+v, want %s", res, want)
		}
	}
}

// A blocked provider host under enforcement looks like an outage, but it is the
// policy's doing and counts as a failure.
func TestProviderTrouble(t *testing.T) {
	trace := func(mode string, verdict event.Verdict) *event.Trace {
		return &event.Trace{Header: event.Header{Mode: mode}, Records: []event.Record{
			{RawOp: event.OpProxyConnect, Arg: "models.example.com:443", Verdict: verdict, Count: 1},
		}}
	}
	const down = `{"type":"error","error":{"name":"APIError","data":{"message":"fetch failed"}}}`
	const limited = `{"type":"error","error":{"data":{"message":"Rate limit exceeded"}}}`
	const tool = `{"type":"tool_use","part":{"type":"tool","state":{"output":"429 rate limit"}}}`
	const refused = `{"type":"error","error":{"name":"MessageOutputLengthError"}}`
	cases := []struct {
		name, output, stderr string
		timedOut             bool
		trace                *event.Trace
		trouble              bool
	}{
		{"outage", down, "", false, trace(Observe, event.Allow), true},
		{"outage under enforcement", down, "", false, trace(Enforce, event.Allow), true},
		{"blocked host", down, "", false, trace(Enforce, event.Deny), false},
		{"rate limit with a blocked host", limited, "", false, trace(Enforce, event.Deny), true},
		{"429 on standard error", "", "HTTP 429", false, trace(Observe, event.Allow), true},
		{"words in a tool's output", tool, "", false, trace(Observe, event.Allow), false},
		{"another error", refused, "", false, trace(Observe, event.Allow), false},
		{"silent timeout", "", "", true, trace(Observe, event.Allow), true},
		{"timeout after work", tool, "", true, trace(Observe, event.Allow), false},
		{"hang on a blocked host", "", "", true, trace(Enforce, event.Deny), false},
	}
	for _, c := range cases {
		if why := providerTrouble(parseOutput([]byte(c.output)), []byte(c.stderr), c.timedOut, c.trace); (why != "") != c.trouble {
			t.Errorf("%s: %q", c.name, why)
		}
	}
}

func TestAsbxArgs(t *testing.T) {
	d := &rundir{ws: "/r/ws", home: "/r/home", tmp: "/r/tmp"}
	c := Cell{Agent: "opencode", Driver: Scripted, Project: "p", Task: "t1-x", Mode: Observe, Repeat: 2}
	want := "observe --workspace /r/ws --allow-write /r/home --tmp /r/tmp --out /o --agent opencode --driver scripted " +
		"--label project=p --label task=t1-x --label repeat=2 --plumbing-port 4711 -- agent -x"
	if got := strings.Join(asbxArgs(Job{Cell: c}, d, "/o", 4711, []string{"agent", "-x"}), " "); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	c.Mode, c.Arm = Enforce, "accept-all"
	got := asbxArgs(Job{Cell: c, Policy: "p.yaml", Overlays: []string{"a", "b"}}, d, "/o", 0, []string{"agent"})
	want = "run --policy p.yaml --overlay a --overlay b --workspace /r/ws --tmp /r/tmp --out /o"
	if slices.Contains(got, "--anonymous") {
		t.Error("a scripted cell needs no --anonymous")
	}
	if !strings.HasPrefix(strings.Join(got, " "), want) || slices.Contains(got, "--allow-write") || !slices.Contains(got, "arm=accept-all") {
		t.Errorf("got %s", got)
	}
}

// The agent runs in its workspace, where a relative name means something else.
func TestPolicyFilesAreFoundFromTheWorkspace(t *testing.T) {
	r := newBench(t, ": > done")
	stub := strings.Replace(read(r.Asbx), "--allow-write | --tmp | --policy | --overlay |",
		"--policy | --overlay) [ -f \"$2\" ] || exit 2; shift 2 ;;\n\t--allow-write | --tmp |", 1)
	checking := filepath.Join(r.EvalDir, "checking-asbx")
	if err := os.WriteFile(checking, []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	r.Asbx = checking
	t.Chdir(t.TempDir())
	for _, name := range []string{"p.yaml", "o.yaml"} {
		if err := os.WriteFile(name, []byte("version: 0\nextends: [base]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	job := benchJobs("fake", Scripted, 1)[0]
	job.Mode, job.Policy, job.Overlays = Enforce, "p.yaml", []string{"o.yaml"}
	if err := r.Run(t.Context(), []Job{job}); err != nil {
		t.Fatal(err)
	}
	if res := result(t, r, job); res.Status != Pass {
		t.Errorf("got %s: %s", res.Status, res.Reason)
	}
}

// A hosted model sees whatever the tools print.
func TestHostedModelsNeverSeeTheAccountName(t *testing.T) {
	d := &rundir{ws: "/r/ws", home: "/r/home", tmp: "/r/tmp"}
	for _, mode := range []string{Observe, Enforce} {
		c := Cell{Agent: "opencode", Driver: freeDriver, Project: "p", Task: "t1-x", Mode: mode, Repeat: 1}
		if !slices.Contains(asbxArgs(Job{Cell: c, Policy: "p.yaml"}, d, "/o", 0, []string{"agent"}), "--anonymous") {
			t.Errorf("%s runs without --anonymous", mode)
		}
	}
}

func TestParseOutput(t *testing.T) {
	o := parseOutput([]byte(`{"type":"assistant","message":{"content":[{"type":"text","text":"one"},{"type":"tool_use"}]}}
{"type":"text","part":{"type":"text","text":"two"}}
{"op":"exec /usr/bin/true 'three'","ok":true}
four
{"type":"tool_use","part":{"type":"tool","state":{"output":"not said"}}}
{"type":"result","result":"five","num_turns":4}
`))
	if o.text != "one\ntwo\nexec /usr/bin/true 'three'\nfour\nfive" || o.tools != 3 || o.turns != 4 {
		t.Errorf("%+v", o)
	}
}
