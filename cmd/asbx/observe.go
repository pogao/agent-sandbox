package main

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/backend"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/lint"
	"github.com/pogao/agent-sandbox/internal/netproxy"
	"github.com/pogao/agent-sandbox/internal/policy"
)

const observeUsage = "observe [--workspace DIR] [--allow-write PATH]... [--pass NAME]... [--out DIR] [--tmp DIR] [--agent NAME] [--agent-version V] [--driver NAME] [--label K=V]... [--plumbing-port N]... [--anonymous] -- COMMAND"

// notABoundary is the first line of every recording.
const notABoundary = "asbx: observe records what the command does and is not a boundary: the command may reach every public host and read what your account can, apart from the sensitive and guarded lists. For an agent on content you did not write, use asbx run with the built-in default, then asbx policy suggest.\n"

func observe(args []string) error {
	var s session
	fs := newFlags()
	s.register(fs)
	argv, err := parse(fs, observeUsage, args)
	if err != nil {
		return err
	}
	provider, err := checkPass(s.pass)
	if err != nil {
		return err
	}
	if err := s.prepare(argv); err != nil {
		return err
	}
	defer s.cleanup()
	// An empty document resolves to the sensitive list and the pinned paths.
	p, err := resolve(&policy.Document{}, s.dirs)
	if err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, notABoundary)
	if len(provider) > 0 {
		fmt.Fprintf(os.Stderr, "asbx: --pass %s: the variables of model providers and code hosts reach no run, whatever --pass says.\n", strings.Join(provider, ", "))
	}
	env, held := withhold(parentEnv(), s.pass)
	if len(held) > 0 {
		fmt.Fprintf(os.Stderr, "asbx: not passed, because they look like secrets or point at a service outside the sandbox: %s. Pass one the command needs with --pass NAME.\n", strings.Join(held, ", "))
	}
	// Every host is allowed, so any may carry something other than TLS, and
	// the handshake check only notes what it finds: refusing another name or an
	// encrypted hello protects nothing here, and would stop the recording of
	// anything that drives a browser.
	anyHost := func(string) bool { return true }
	t, err := s.execute(backend.Observe, p, env, netproxy.Config{NotTLS: anyHost, Observe: true}, private(s.dirs), accesslog.All, "")
	if err != nil {
		return err
	}
	defer fmt.Fprint(os.Stderr, s.logLine)
	events, denied := t.Events(), 0
	for _, e := range events {
		if e.Verdict == event.Deny {
			denied++
		}
	}
	fmt.Fprintf(os.Stderr, "asbx: %d distinct events, %d of them denied, in %s\n", len(events), denied, s.tracePath())
	if t.Incomplete != "" {
		fmt.Fprintf(os.Stderr, "asbx: the trace may be incomplete: %s\n", t.Incomplete)
	}
	if t.ExitCode != 0 {
		return exitCode(t.ExitCode)
	}
	return nil
}

// withhold removes from env the variables that look like secrets or point at a
// service outside the sandbox, except those named in pass, and returns their
// names as asbx log would print them.
func withhold(env map[string]string, pass []string) (map[string]string, []string) {
	var held []string
	for name := range env {
		if withheldVariable(name) && !slices.Contains(pass, name) {
			delete(env, name)
			held = append(held, accesslog.Show(name))
		}
	}
	slices.Sort(held)
	return env, held
}

// checkPass refuses a --pass that is not the name of one variable, and
// returns the names that no run gets, whatever --pass says.
func checkPass(pass []string) (provider []string, err error) {
	for _, name := range pass {
		if name == "" || strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			return nil, fmt.Errorf("--pass %s: name one variable, not a pattern; repeat --pass for each", accesslog.Show(name))
		}
		if matchesName(providerVars, name) {
			provider = append(provider, name)
		}
	}
	return provider, nil
}

// withheldVariable reports a variable that a recording does not get unless it
// is named: one whose name looks like a secret, one that names a database with
// its password, and one that points at a service outside the sandbox.
func withheldVariable(name string) bool {
	upper := strings.ToUpper(name)
	return lint.SecretName(name) || slices.Contains(handleVariables, name) || upper == "DATABASE_URL" ||
		strings.HasSuffix(upper, "_DSN") || slices.Contains(strings.Split(upper, "_"), "AUTH")
}

// private lists what a recording may not read: the owner's own files or, for a
// run with another home, all of the real one. The workspace stays readable.
func private(d policy.Dirs) []string {
	if d.Home != d.RealHome {
		return []string{d.RealHome}
	}
	var out []string
	for _, dir := range append(slices.Clone(policy.Personal), policy.PersonalData...) {
		if rest, ok := strings.CutPrefix(dir, "~"); ok {
			dir = d.RealHome + rest
		}
		if d.RealHome == dir || strings.HasPrefix(d.RealHome, dir+"/") { // a home on another disk
			continue
		}
		out = append(out, dir)
	}
	return out
}
