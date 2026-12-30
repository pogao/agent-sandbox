package main

import (
	"fmt"
	"os"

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
	var denyRead []string
	if s.dirs.Home != s.dirs.RealHome {
		denyRead = []string{s.dirs.RealHome}
	}
	t, proxy, err := s.execute(backend.Observe, p, parentEnv(), netproxy.Config{}, denyRead, true, "")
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
