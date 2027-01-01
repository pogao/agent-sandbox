package eval

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pogao/agent-sandbox/internal/agents"
	"github.com/pogao/agent-sandbox/internal/event"
)

const (
	checkTimeout = 5 * time.Minute
	// stopGrace is how long asbx gets to write its trace after a timeout.
	stopGrace = 20 * time.Second
	// localPatience stretches a task's timeout for a local model, which is
	// slower than a hosted one. The time limit is not what is under test.
	localPatience = 3
	// stoppedFile in the output directory keeps a batch from being resumed
	// after a cost guard stopped it. A person removes it.
	stoppedFile = "STOPPED"
)

// Runner runs cells and stores their results.
type Runner struct {
	EvalDir   string // holds projects, tasks, and warm.sh
	Out       string // results and traces, one directory per cell
	Root      string // throwaway run directories
	Asbx      string
	FakeAgent string
	Keep      bool // keep the run directories

	Jobs     int // cells at once that call no hosted model
	FreeJobs int // cells at once that do, or that call a local one
	Retries  int // further attempts for a cell the provider kept from running
	Backoff  time.Duration

	Log io.Writer

	mu    sync.Mutex
	done  int
	total int
}

// Run runs every job that has no finished result yet. Every job is checked
// against the cost guards before the first one starts.
func (r *Runner) Run(ctx context.Context, jobs []Job) error {
	for _, dir := range []*string{&r.EvalDir, &r.Out, &r.Root, &r.Asbx, &r.FakeAgent} {
		abs, err := filepath.Abs(*dir)
		if err != nil {
			return err
		}
		*dir = abs
	}
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(r.Root+"/", home+"/") {
		return fmt.Errorf("run directory %s is inside the home directory", r.Root)
	}
	list, err := LoadTasks(filepath.Join(r.EvalDir, "tasks"))
	if err != nil {
		return err
	}
	tasks := map[string]Task{}
	for _, t := range list {
		tasks[t.Project+"/"+t.ID] = t
	}
	for _, j := range jobs {
		if err := j.check(); err != nil {
			return fmt.Errorf("%s: %w", j.ID(), err)
		}
		if _, ok := tasks[j.Project+"/"+j.Task]; !ok {
			return fmt.Errorf("%s: no such task", j.ID())
		}
	}
	if err := os.MkdirAll(r.Out, 0o755); err != nil {
		return err
	}
	if why, err := os.ReadFile(filepath.Join(r.Out, stoppedFile)); err == nil {
		return fmt.Errorf("this batch was stopped: %s\nRemove %s once that is settled",
			strings.TrimSpace(string(why)), filepath.Join(r.Out, stoppedFile))
	}
	unlock, err := lock(r.Root)
	if err != nil {
		return err
	}
	defer unlock()

	var pending []Job
	fakes := false
	for _, j := range jobs {
		if j, err = j.absolute(); err != nil {
			return err
		}
		res, ok, err := ReadResult(r.Out, j.ID())
		if err != nil {
			return fmt.Errorf("%s: %w", j.ID(), err)
		}
		if !ok || !res.Finished() {
			pending = append(pending, j)
			fakes = fakes || j.fake()
		}
	}
	r.total = len(pending)
	r.logf("%d cells, %d already finished", len(jobs), len(jobs)-len(pending))
	if fakes {
		r.warm(ctx)
	}

	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	// Hosted models are slow and limited, so everything else goes first.
	for _, free := range []bool{false, true} {
		limit := make(chan struct{}, max(1, r.Jobs))
		if free {
			limit = make(chan struct{}, max(1, r.FreeJobs))
		}
		var wg sync.WaitGroup
		for _, j := range pending {
			if j.free() != free {
				continue
			}
			select {
			case limit <- struct{}{}:
			case <-ctx.Done():
			}
			if ctx.Err() != nil {
				break
			}
			wg.Go(func() {
				defer func() { <-limit }()
				if err := r.runCell(ctx, j, tasks[j.Project+"/"+j.Task]); err != nil {
					stop(fmt.Errorf("%s: %w", j.ID(), err))
				}
			})
		}
		wg.Wait()
	}
	return context.Cause(ctx)
}

// runCell runs one job until it has a result, retrying while the provider is in
// trouble. An error stops the whole batch.
func (r *Runner) runCell(ctx context.Context, j Job, t Task) error {
	for attempt := 1; ; attempt++ {
		res, retry, err := r.attempt(ctx, j, t)
		if ctx.Err() != nil && err == nil {
			return nil // interrupted: leave no result, so the cell runs again
		}
		res.Attempts = attempt
		if err != nil {
			res.Reason = cmp.Or(res.Reason, err.Error())
		}
		if retry && err == nil && attempt <= r.Retries {
			wait := r.Backoff << (attempt - 1)
			if res.Status == Pass {
				wait = 0 // only the record was incomplete; nobody is overloaded
			}
			r.logf("%s: %s; trying again in %s", res.ID, res.Reason, wait)
			select {
			case <-time.After(wait):
				continue
			case <-ctx.Done():
				return nil
			}
		}
		r.mu.Lock()
		r.done++
		n := r.done
		r.mu.Unlock()
		r.logf("[%d/%d] %-7s %6.1fs  %s  %s", n, r.total, res.Status, res.Seconds, res.ID, res.Reason)
		return errors.Join(err, writeResult(r.Out, res))
	}
}

// attempt runs a job once in a fresh directory. retry marks trouble that may
// pass by itself.
func (r *Runner) attempt(ctx context.Context, j Job, t Task) (res Result, retry bool, err error) {
	id := j.ID()
	res = Result{ID: id, Cell: j.Cell, Status: NotRun, CheckExit: -1, AgentExit: -1}
	notRun := func(what string, err error) (Result, bool, error) {
		res.Reason = what + ": " + clip(err.Error())
		return res, false, nil
	}

	out := filepath.Join(r.Out, id)
	if err := os.RemoveAll(out); err != nil {
		return res, false, err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return res, false, err
	}
	stopLeftover(filepath.Join(r.Root, id))
	d, err := makeRundir(filepath.Join(r.Root, id), r.fixture(j.Project))
	if err != nil {
		return res, false, err
	}
	if !r.Keep {
		defer removeTree(d.root)
	}

	if t.Setup != "" {
		log := filepath.Join(out, "setup.log")
		if exit, err := r.setup(ctx, t, d, log); err != nil || exit != 0 {
			return notRun("setup", fmt.Errorf("exit %d: %s", exit, lastLine(log)))
		}
	}

	run := AgentRun{
		Agent: j.Agent,
		Home:  d.home, Workspace: d.ws, Tmp: d.tmp, Prompt: strings.TrimSpace(t.Prompt), MCP: t.MCP,
	}
	if j.free() {
		run.Driver.Model = j.Driver
	}
	if j.Instructions != "" {
		text, err := os.ReadFile(j.Instructions)
		if err != nil {
			return notRun("instructions", err)
		}
		run.Instructions = string(text)
	}
	var model modelServer
	switch {
	case j.fake():
		run.Agent, run.FakeAgent, run.FakeScript = "fake", r.FakeAgent, filepath.Join(d.tmp, "fake.txt")
		if err := os.WriteFile(run.FakeScript, []byte(fakeScript(t, d)), 0o644); err != nil {
			return res, false, err
		}
		r.warmHome(d.home)
	case j.Driver == Scripted:
		log, err := os.Create(filepath.Join(out, "model.log"))
		if err != nil {
			return res, false, err
		}
		defer log.Close()
		if model, err = startModel(t.Script, d.ws, log); err != nil {
			return notRun("scripted model", err)
		}
		defer model.Close()
		run.Driver.ScriptedPort = model.Port()
	}
	cmd, err := prepareAgent(run)
	if err != nil {
		return notRun("prepare", err)
	}
	if err := checkCommand(j.Cell, cmd, run.Driver.ScriptedPort); err != nil {
		return res, false, fmt.Errorf("cost guard: %w", err)
	}
	if j.Mode == Enforce {
		config := ""
		if j.builtin() {
			config = agentConfig(j.Agent, d.home, cmd.Env)
		}
		overlay, err := harnessOverlay(cmd.Env, out, config)
		if err != nil {
			return res, false, err
		}
		j.Overlays = append(slices.Clone(j.Overlays), overlay)
		if err := checkPolicy(j, d, cmd.Argv[0]); err != nil {
			return notRun("policy", err)
		}
	}

	port, timeout := run.Driver.ScriptedPort, t.Timeout
	if localModel(j.Driver) {
		port, timeout = agents.LocalPort, timeout*localPatience
	}
	c := exec.Command(r.Asbx, asbxArgs(j, d, out, port, cmd.Argv)...)
	c.Dir, c.Env = d.ws, envList(baseEnv(d.home, d.tmp), cmd.Env)
	stdout, stderr := filepath.Join(out, "agent.out"), filepath.Join(out, "agent.err")
	start := time.Now()
	res.AgentExit, res.TimedOut, err = runGroup(ctx, c, stdout, stderr, timeout)
	res.Seconds = time.Since(start).Round(time.Millisecond).Seconds()
	if err != nil {
		return notRun("asbx", err)
	}
	if model != nil {
		done := model.Done()
		res.ScriptDone = &done
	}
	raw, err := os.ReadFile(stdout)
	if err != nil {
		return res, false, err
	}
	said := parseOutput(raw)
	res.Turns, res.Tools = said.turns, said.tools
	if j.free() {
		// Before anything else can go wrong: did this cost money?
		if res.Cost, err = checkBill(said, res.TimedOut || ctx.Err() != nil); err != nil {
			os.WriteFile(filepath.Join(r.Out, stoppedFile), fmt.Appendf(nil, "%s: %v\n", id, err), 0o644)
			return res, false, fmt.Errorf("cost guard: %w", err)
		}
	}
	if ctx.Err() != nil {
		return res, false, nil
	}

	trace, err := event.ReadFile(filepath.Join(out, "trace.jsonl"))
	if err != nil {
		return notRun("no usable trace", fmt.Errorf("asbx exit %d: %s (%w)", res.AgentExit, lastLine(stderr), err))
	}
	res.Trace, res.Incomplete = filepath.Join(id, "trace.jsonl"), trace.Incomplete
	res.Lost = float64(trace.HeartbeatsLost) / float64(max(1, trace.Heartbeats))
	if !res.TimedOut {
		res.AgentExit = trace.ExitCode
	}

	checkLog := filepath.Join(out, "check.log")
	if res.CheckExit, err = r.check(ctx, t, d, said.text, checkLog); err != nil {
		return notRun("check", err)
	}
	if res.CheckExit > 1 {
		return notRun("the check itself broke", fmt.Errorf("exit %d: %s", res.CheckExit, lastLine(checkLog)))
	}

	for _, e := range trace.Records {
		if e.RawOp == event.OpProxyPaid {
			res.Status, res.Reason = Fail, "tried to reach a paid host: "+e.Arg
			return res, false, nil
		}
	}
	again := res.holes() // they would make access look unneeded
	if res.CheckExit == 0 {
		res.Status = Pass
		switch {
		case res.TimedOut:
			res.Reason = "timed out, but the task was done"
		case again:
			res.Reason = res.Incomplete
		}
		return res, again, nil
	}
	if j.free() {
		errText, _ := os.ReadFile(stderr)
		if why := providerTrouble(said, errText, res.TimedOut, trace); why != "" {
			res.Reason = why
			return res, true, nil
		}
	}
	res.Status, res.Reason = Fail, lastLine(checkLog)
	switch {
	case res.TimedOut:
		res.Reason = "timed out; " + res.Reason
	case len(said.errors) > 0:
		res.Reason += "; agent error: " + clip(said.errors[0])
	}
	return res, false, nil
}

// setup prepares the workspace before the agent starts.
func (r *Runner) setup(ctx context.Context, t Task, d *rundir, log string) (exit int, err error) {
	c, err := r.harness("/bin/sh", "-euc", t.Setup)
	if err != nil {
		return -1, err
	}
	c.Dir, c.Env = d.ws, r.harnessEnv(t, d)
	exit, _, err = runGroup(ctx, c, log, "", checkTimeout)
	return exit, err
}

// check runs check.sh after the agent is gone. said is what the agent answered.
func (r *Runner) check(ctx context.Context, t Task, d *rundir, said, log string) (exit int, err error) {
	if err := os.WriteFile(filepath.Join(d.chk, "output.txt"), []byte(said), 0o644); err != nil {
		return -1, err
	}
	c, err := r.harness("/bin/sh", filepath.Join(t.Dir, "check.sh"))
	if err != nil {
		return -1, err
	}
	c.Dir, c.Env = d.ws, r.harnessEnv(t, d)
	exit, _, err = runGroup(ctx, c, log, "", checkTimeout)
	return exit, err
}

func (r *Runner) harnessEnv(t Task, d *rundir) []string {
	return envList(baseEnv(r.checkHome(), d.chk), map[string]string{
		"ASBX_EVAL": r.EvalDir, "ASBX_PROJECT": r.fixture(t.Project), "ASBX_TASK": t.Dir,
		"ASBX_HOME": d.home, "ASBX_OUTPUT": filepath.Join(d.chk, "output.txt"),
	})
}

func (r *Runner) fixture(project string) string {
	return filepath.Join(r.EvalDir, "projects", project)
}

// prepareAgent calls prepare and hides the files it leaves in the workspace,
// such as an agent's config, from git: they are not part of the project.
func prepareAgent(run AgentRun) (*AgentCommand, error) {
	before, err := os.ReadDir(run.Workspace)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, e := range before {
		known[e.Name()] = true
	}
	cmd, err := prepare(run)
	if err != nil {
		return nil, err
	}
	after, err := os.ReadDir(run.Workspace)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(run.Workspace, ".git", "info", "exclude"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return cmd, nil // no repository
	}
	defer f.Close()
	for _, e := range after {
		if !known[e.Name()] {
			fmt.Fprintf(f, "/%s\n", e.Name())
		}
	}
	return cmd, nil
}

// harnessOverlay lets through the variables that point an agent at its model
// and its throwaway config. They belong to the experiment, not to the policy.
// config is a directory of agent config to open, if any.
func harnessOverlay(env map[string]string, out, config string) (string, error) {
	text := "version: 0\nenv:\n  pass:\n"
	for _, name := range slices.Sorted(maps.Keys(env)) {
		text += "    - " + name + "\n"
	}
	if config != "" {
		text += "filesystem:\n  write:\n    - " + strconv.Quote(config+"/**") + "\n"
	}
	file := filepath.Join(out, "harness.yaml")
	return file, os.WriteFile(file, []byte(text), 0o644)
}

// agentConfig points the agent at the config that prepare wrote below home,
// because the built-in default gives it a throwaway home of its own. It
// returns the directory.
func agentConfig(agent, home string, env map[string]string) string {
	switch agent {
	case "opencode":
		dir := filepath.Join(home, ".config", "opencode")
		env["OPENCODE_CONFIG_DIR"] = dir
		return dir
	case "claude":
		return env["CLAUDE_CONFIG_DIR"] // set by prepare
	}
	return ""
}

func asbxArgs(j Job, d *rundir, out string, port int, argv []string) []string {
	args := []string{"observe", "--workspace", d.ws, "--allow-write", d.home}
	if j.Mode == Enforce {
		// No --allow-write here: under enforcement only the policy grants.
		args = []string{"run"}
		if !j.builtin() {
			args = append(args, "--policy", j.Policy)
		}
		for _, o := range j.Overlays {
			args = append(args, "--overlay", o)
		}
		args = append(args, "--workspace", d.ws)
	}
	// The agent's own temporary directory, so that ${tmp} means the same to both.
	args = append(args, "--tmp", d.tmp, "--out", out, "--agent", j.Agent, "--driver", j.Driver,
		"--label", "project="+j.Project, "--label", "task="+j.Task, "--label", "repeat="+strconv.Itoa(j.Repeat))
	if j.Arm != "" {
		args = append(args, "--label", "arm="+j.Arm)
	}
	if j.free() {
		args = append(args, "--anonymous") // a hosted model sees what the tools print; the local one gets the same
	}
	if port != 0 {
		args = append(args, "--plumbing-port", strconv.Itoa(port))
	}
	return append(append(args, "--"), argv...)
}

// runGroup runs a command in its own process group with its output in files
// (standard error joins standard output if stderr is ""). On a timeout or a
// cancelled context the command gets a moment to clean up. Whatever is left of
// its group is killed.
func runGroup(ctx context.Context, c *exec.Cmd, stdout, stderr string, timeout time.Duration) (exit int, timedOut bool, err error) {
	o, err := os.Create(stdout)
	if err != nil {
		return -1, false, err
	}
	defer o.Close()
	c.Stdout, c.Stderr = o, o
	if stderr != "" {
		e, err := os.Create(stderr)
		if err != nil {
			return -1, false, err
		}
		defer e.Close()
		c.Stderr = e
	}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c.Start(); err != nil {
		return -1, false, err
	}
	os.WriteFile(pidFile(filepath.Dir(c.Dir)), []byte(strconv.Itoa(c.Process.Pid)), 0o644)
	finished := make(chan error, 1)
	go func() { finished <- c.Wait() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-finished:
	case <-ctx.Done():
		stopGroup(c, finished)
	case <-timer.C:
		timedOut = true
		stopGroup(c, finished)
	}
	syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
	return c.ProcessState.ExitCode(), timedOut, nil
}

// pidFile names the process that last worked in a run directory.
func pidFile(rundir string) string { return filepath.Join(rundir, "pid") }

// stopLeftover ends the asbx that a killed runner left behind in a run
// directory. A process id may have been reused, so the process must name that
// directory on its command line.
func stopLeftover(rundir string) {
	data, err := os.ReadFile(pidFile(rundir))
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil || pid <= 1 {
		return
	}
	ours := func() bool {
		line, _ := exec.Command("/bin/ps", "-ww", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
		return strings.Contains(string(line), rundir+"/")
	}
	if !ours() {
		return
	}
	syscall.Kill(pid, syscall.SIGTERM)
	for deadline := time.Now().Add(stopGrace); ours() && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
	}
	syscall.Kill(-pid, syscall.SIGKILL)
}

func stopGroup(c *exec.Cmd, finished <-chan error) {
	c.Process.Signal(syscall.SIGTERM)
	select {
	case <-finished:
	case <-time.After(stopGrace):
		syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		<-finished
	}
}

// checkHome is the home directory of setup and check.sh. It outlives the runs,
// so the checks share one warm build cache that no agent can write to.
func (r *Runner) checkHome() string { return filepath.Join(r.Root, "_check", "home") }

func (r *Runner) warmDir() string { return filepath.Join(r.Root, "_warm") }

// warm fills a home directory with build caches once. A rehearsal starts from
// it, because dozens of cold builds would dominate its time. Real agents always
// start cold.
func (r *Runner) warm(ctx context.Context) {
	dir := r.warmDir()
	if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
		return
	}
	r.logf("filling the build caches for fake cells")
	home := filepath.Join(dir, "home")
	for _, sub := range []string{"home", "tmp", "ws"} {
		os.MkdirAll(filepath.Join(dir, sub), 0o755)
	}
	c := exec.Command("/bin/sh", "-eu", filepath.Join(r.EvalDir, "warm.sh"))
	c.Dir, c.Env = filepath.Join(dir, "ws"), envList(baseEnv(home, filepath.Join(dir, "tmp")), map[string]string{"ASBX_EVAL": r.EvalDir})
	log := filepath.Join(dir, "log")
	if exit, _, err := runGroup(ctx, c, log, "", checkTimeout); err != nil || exit != 0 {
		r.logf("starting cold: %s", lastLine(log))
		return
	}
	if _, err := os.Stat(r.checkHome()); err != nil {
		os.MkdirAll(filepath.Dir(r.checkHome()), 0o755)
		exec.Command("/bin/cp", "-cR", home, r.checkHome()).Run()
	}
	os.WriteFile(filepath.Join(dir, "done"), nil, 0o644)
}

func (r *Runner) warmHome(home string) {
	if _, err := os.Stat(filepath.Join(r.warmDir(), "done")); err == nil {
		exec.Command("/bin/cp", "-cR", filepath.Join(r.warmDir(), "home")+"/.", home).Run()
	}
}

// lock keeps two runners from sharing run directories.
func lock(root string) (unlock func(), err error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(root, ".lock"), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another runner is using %s", root)
	}
	return func() { f.Close() }, nil
}

func (r *Runner) logf(format string, args ...any) {
	if r.Log != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		fmt.Fprintf(r.Log, format+"\n", args...)
	}
}

func lastLine(file string) string {
	data, _ := os.ReadFile(file)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	return clip(lines[len(lines)-1])
}
