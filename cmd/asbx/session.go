package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/backend"
	"github.com/pogao/agent-sandbox/internal/backend/seatbelt"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/netproxy"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// session is what observe and run have in common: one command, one proxy, one
// trace.
type session struct {
	workspace, out, tmp                string
	agent, agentVersion, driver        string
	allowWrite, labels, plumbing, pass list
	anonymous                          bool
	withheld                           []string // variables the policy keeps from the command

	dirs   policy.Dirs
	argv   []string
	ports  []int
	labelM map[string]string
	busy   []int // loopback ports other programs use, if a rule depends on them; set before the run starts
	// ownTmp is set when this session created the temp directory.
	ownTmp bool
	// logLine says where the access log is and what it holds.
	logLine string
}

func (s *session) register(fs *flag.FlagSet) {
	fs.StringVar(&s.workspace, "workspace", "", "")
	fs.StringVar(&s.out, "out", "", "")
	fs.StringVar(&s.tmp, "tmp", "", "")
	fs.StringVar(&s.agent, "agent", "", "")
	fs.StringVar(&s.agentVersion, "agent-version", "", "")
	fs.StringVar(&s.driver, "driver", "", "")
	fs.Var(&s.allowWrite, "allow-write", "")
	fs.Var(&s.pass, "pass", "")
	fs.Var(&s.labels, "label", "")
	fs.Var(&s.plumbing, "plumbing-port", "")
	fs.BoolVar(&s.anonymous, "anonymous", false, "")
}

// prepare checks the arguments and creates the run's directories.
func (s *session) prepare(argv []string) (err error) {
	if len(argv) == 0 {
		return errors.New(`missing the command to run; put it after "--"`)
	}
	exe, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return err
	}
	s.argv = append([]string{exe}, argv[1:]...)
	s.labelM = map[string]string{}
	for _, l := range s.labels {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			return fmt.Errorf("--label %q: want NAME=VALUE", l)
		}
		s.labelM[k] = v
	}
	for _, p := range s.plumbing {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("--plumbing-port %q is not a port", p)
		}
		s.ports = append(s.ports, n)
	}
	if s.dirs, err = currentDirs(s.workspace); err != nil {
		return err
	}
	// The command starts in the workspace. Nothing is made or started before
	// the directories the run is given are checked.
	if err := checkDir("workspace", s.dirs.Workspace, false); err != nil {
		return err
	}
	if s.tmp != "" {
		if s.tmp, err = filepath.Abs(s.tmp); err != nil {
			return err
		}
		if err := checkDir("--tmp", s.tmp, true); err != nil {
			return err
		}
	}
	if s.out == "" {
		s.out = filepath.Join("runs", time.Now().Format("20060102-150405"))
	}
	if err := os.MkdirAll(s.out, 0o755); err != nil {
		return fmt.Errorf("--out %s cannot be made: %w", s.out, err)
	}
	if s.out, err = filepath.Abs(s.out); err != nil {
		return err
	}
	s.out = canon(s.out)
	if s.tmp == "" {
		// Directly below /tmp, because Unix socket paths may not exceed 104 bytes.
		if s.tmp, err = os.MkdirTemp("/tmp", "asbx-"); err != nil {
			return err
		}
		s.ownTmp = true
	}
	s.dirs.Tmp = canon(s.tmp)
	return nil
}

// Permissions for access(2), the same on macOS and Linux.
const (
	mayWrite = 2
	mayRead  = 4
	mayEnter = 1
)

// checkDir refuses a directory the run is given that is missing, is not a
// directory, or that this account cannot read, enter, and, if write is set,
// write. The kernel's own error would name sandbox-exec instead.
func checkDir(what, dir string, write bool) error {
	fi, err := os.Stat(dir)
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s %s does not exist", what, dir)
	case err != nil:
		return fmt.Errorf("%s %s cannot be read: %w", what, dir, err)
	case !fi.IsDir():
		return fmt.Errorf("%s %s is not a directory", what, dir)
	}
	if err := syscall.Access(dir, mayRead|mayEnter); err != nil {
		return fmt.Errorf("%s %s cannot be read: %w", what, dir, err)
	}
	if write {
		if err := syscall.Access(dir, mayWrite); err != nil {
			return fmt.Errorf("%s %s cannot be written: %w", what, dir, err)
		}
	}
	return nil
}

func (s *session) cleanup() {
	if s.ownTmp {
		os.RemoveAll(s.dirs.Tmp)
	}
}

// providerVars hold credentials or addresses of model providers. No run ever
// sees them (PLAN.md §12.1).
var providerVars = []string{
	"ANTHROPIC_*", "OPENAI_*", "AZURE_OPENAI_*", "GEMINI_*", "GOOGLE_API_KEY", "GOOGLE_GENERATIVE_AI_*",
	"GOOGLE_APPLICATION_CREDENTIALS", "VERTEX_*", "AWS_*", "OPENROUTER_*", "GROQ_*", "MISTRAL_*",
	"XAI_*", "DEEPSEEK_*", "COHERE_*", "TOGETHER_*", "FIREWORKS_*", "PERPLEXITY_*", "CEREBRAS_*",
	"CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_*", "GITHUB_TOKEN", "GH_TOKEN", "COPILOT_*", "OPENCODE_API_KEY",
}

func matchesName(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		if prefix, ok := strings.CutSuffix(p, "*"); ok {
			return strings.HasPrefix(name, prefix)
		}
		return p == name
	})
}

// runtimeEnv adds what the sandbox itself needs to base: the proxy address and
// the run's directories. The variables in through get the proxy address too.
func runtimeEnv(base map[string]string, dirs policy.Dirs, proxyPort int, through ...string) map[string]string {
	proxy := (&url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(proxyPort)}).String()
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		base[name], base[strings.ToLower(name)] = proxy, proxy
	}
	for _, name := range through {
		base[name] = proxy
	}
	base["NO_PROXY"], base["no_proxy"] = "localhost,127.0.0.1,::1", "localhost,127.0.0.1,::1"
	base["NODE_USE_ENV_PROXY"] = "1" // Node's own fetch ignores the proxy without it
	base["TMPDIR"] = dirs.Tmp
	base["TMPPREFIX"] = dirs.Tmp + "/zsh" // zsh keeps here-documents in /tmp without it
	return base
}

// parentEnv is asbx's own environment without provider variables. A scripted
// model is the exception: its address is on loopback and its key is a dummy.
func parentEnv() map[string]string {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		if !matchesName(providerVars, name) || scriptedValue(name, value) {
			env[name] = value
		}
	}
	return env
}

func scriptedValue(name, value string) bool {
	switch name {
	case "ANTHROPIC_BASE_URL":
		u, err := url.Parse(value)
		return err == nil && u.Hostname() == "127.0.0.1"
	case "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY":
		return value == "dummy"
	case "ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL":
		return true // names only
	}
	return false
}

func envList(env map[string]string) (list, names []string) {
	for name, value := range env {
		names = append(names, name)
		list = append(list, name+"="+value)
	}
	slices.Sort(names)
	slices.Sort(list)
	return list, names
}

// execute runs the command, writes the trace and the access log, and warns of
// paid attempts.
func (s *session) execute(mode backend.Mode, p *policy.Policy, env map[string]string, proxyConfig netproxy.Config, denyRead []string, level, policyHash string) (_ *event.Trace, err error) {
	if err := guard(p, s.out); err != nil {
		return nil, err
	}
	// From before the log exists until its footer is written, a signal does
	// not end asbx: it stops a run that has not started, goes to the command
	// while it runs, and waits for the last reports after that.
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(signals)
	alog, err := s.openAccessLog(mode, p, level, policyHash)
	if err != nil {
		return nil, err
	}
	var res *backend.Result
	defer func() {
		if s.logLine = alog.close(res, err); err != nil {
			fmt.Fprint(os.Stderr, s.logLine)
		}
	}()
	proxyConfig.Log = alog.proxy
	proxy, err := netproxy.Start(proxyConfig)
	if err != nil {
		return nil, err
	}
	defer alog.closeProxy(proxy) // before the log's footer
	ports := append([]int{proxy.Port()}, s.ports...)
	opensPorts := mode == backend.Observe || p.AnyLoopback()
	if opensPorts {
		busy, err := seatbelt.BusyPorts()
		if err != nil {
			return nil, err
		}
		s.busy = slices.DeleteFunc(busy, func(p int) bool { return slices.Contains(ports, p) })
	}
	alog.ports(ports, s.busy, opensPorts)
	if file, err := writeRoots(s.dirs.Tmp); err != nil {
		fmt.Fprintf(os.Stderr, "asbx: no file of the system's trusted roots for the run (%v), so curl, git, and Go may fail to check TLS certificates\n", err)
	} else if mode == backend.Observe || policy.Decide(p, event.Event{Kind: event.FSRead, Target: file}).Allow {
		pointAtRoots(env, file)
	}
	list, names := envList(runtimeEnv(env, s.dirs, proxy.Port(), p.Packages.RunProxyVars()...))
	select {
	case sig := <-signals:
		return nil, fmt.Errorf("interrupted by %v before the command started", sig)
	default:
	}
	be := seatbelt.New()
	res, err = be.Run(context.Background(), backend.Spec{
		Mode: mode, Argv: s.argv, Dir: s.dirs.Workspace, Env: list, Policy: p,
		AllowWrite: s.writable(), DenyRead: denyRead, PlumbingPorts: ports, BusyPorts: s.busy, ReportAllows: level == accesslog.All, ReportActions: level == accesslog.Actions, Anonymous: s.anonymous,
		Report: alog.kernel, Signals: signals,
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
	})
	reportPaid(proxy)
	reportHandshakes(os.Stderr, proxy.Refused())
	if err != nil {
		return nil, err
	}
	busy := s.busy
	if !opensPorts {
		// Finding them all takes longer than the rest of the start, and here it
		// only matters whether a refused port leads to a service on this machine.
		busy = slices.DeleteFunc(event.RefusedPorts(res.Records), func(p int) bool { return !seatbelt.PortInUse(p) })
	}
	t := &event.Trace{
		Header: event.Header{
			Mode: string(mode), Backend: be.Name(), OS: res.OS, Commit: commit(),
			Executable: s.argv[0], Agent: s.agent, AgentVersion: s.agentVersion, Driver: s.driver, Labels: s.labelM,
			Home: s.dirs.Home, RealHome: s.dirs.RealHome, Workspace: s.dirs.Workspace, Tmp: s.dirs.Tmp,
			PolicyHash: policyHash, EnvNames: names, EnvWithheld: s.withheld, PlumbingPorts: ports, BusyPorts: busy, Anonymous: s.anonymous,
			Start: res.Start, End: res.End, ExitCode: res.ExitCode,
			Heartbeats: res.Heartbeats, HeartbeatsLost: res.HeartbeatsLost, Incomplete: res.Incomplete,
		},
		Records: append(res.Records, proxy.Records()...),
	}
	return t, t.WriteFile(s.tracePath())
}

func (s *session) tracePath() string { return filepath.Join(s.out, "trace.jsonl") }

func (s *session) writable() []string {
	dirs := []string{s.dirs.Workspace, s.dirs.Tmp}
	for _, d := range s.allowWrite {
		if abs, err := filepath.Abs(d); err == nil {
			dirs = append(dirs, canon(abs))
		}
	}
	return dirs
}

func commit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	rev, dirty := "", ""
	for _, s := range info.Settings {
		switch {
		case s.Key == "vcs.revision":
			rev = s.Value[:min(12, len(s.Value))]
		case s.Key == "vcs.modified" && s.Value == "true":
			dirty = "+dirty"
		}
	}
	return rev + dirty
}

// reportPaid warns loudly: a paid attempt breaks the cost rule, even though it
// was refused.
func reportPaid(proxy *netproxy.Proxy) {
	if paid := proxy.Paid(); len(paid) > 0 {
		slices.Sort(paid)
		fmt.Fprintf(os.Stderr, "asbx: REFUSED %d attempts to reach paid model hosts: %s\n", len(paid), strings.Join(slices.Compact(paid), ", "))
	}
}

// isLocalTarget reports a "host:port" that names an address or loopback
// itself, rather than a name that has to be looked up.
func isLocalTarget(target string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	_, err = netip.ParseAddr(host)
	return err == nil || host == "localhost" || strings.HasSuffix(host, ".localhost")
}
