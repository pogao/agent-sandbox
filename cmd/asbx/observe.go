package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/pogao/agent-sandbox/internal/backend"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/netproxy"
	"github.com/pogao/agent-sandbox/internal/policy"
)

const observeUsage = "observe [--workspace DIR] [--allow-write PATH]... [--out DIR] [--tmp DIR] [--agent NAME] [--driver NAME] [--label K=V]... [--plumbing-port N]... [--anonymous] -- COMMAND"

func observe(args []string) error {
	var s session
	fs := newFlags(observeUsage)
	s.register(fs)
	argv, err := parse(fs, observeUsage, args)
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
	t, proxy, err := s.execute(backend.Observe, p, parentEnv(), netproxy.Config{}, private(s.dirs), true, "")
	if err != nil {
		return err
	}
	reportPaid(proxy)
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

// private lists what a recording may not read: the owner's own files or, for a
// run with another home, all of the real one. The workspace stays readable.
func private(d policy.Dirs) []string {
	if d.Home != d.RealHome {
		return []string{d.RealHome}
	}
	var out []string
	for _, dir := range policy.Personal {
		out = append(out, d.RealHome+strings.TrimPrefix(dir, "~"))
	}
	return out
}
