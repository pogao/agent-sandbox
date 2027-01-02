package main

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/netproxy"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// What asbx run --allow-paid-models changes (docs/security-model.md). Only
// the flag lifts the refusal of paid model hosts and lets the variables of
// env.credentials through: no policy, preset, overlay, or environment
// variable can. The project's tests and evaluation never give it against a
// real provider (TestNothingPassesAllowPaidModels).

const allowPaidFlag = "--allow-paid-models"

// paidStart is the first line of a run given the flag: that paid model hosts
// are open, and which of them the policy allows.
func paidStart(p *policy.Policy) string {
	allowed := paidRules(p)
	if len(allowed) == 0 {
		return fmt.Sprintf("asbx: %s: paid model hosts are open to this run where the policy allows them, and it allows none\n", allowPaidFlag)
	}
	return fmt.Sprintf("asbx: %s: paid model hosts are open to this run where the policy allows them: %s\n", allowPaidFlag, strings.Join(allowed, ", "))
}

// paidRules lists the network.allow rules that reach a paid model host.
func paidRules(p *policy.Policy) []string {
	var out []string
	for _, r := range p.NetAllow {
		if reachesPaid(p, r) && !slices.Contains(out, r.Text) {
			out = append(out, r.Text)
		}
	}
	return out
}

// reachesPaid reports whether a network rule reaches a paid model host. An
// exact host counts only if no deny takes it back.
func reachesPaid(p *policy.Policy, r policy.Rule) bool {
	if r.Host.AnyHost() {
		return true
	}
	if suffix, ok := r.Host.Wildcard(); ok {
		return netproxy.PaidUnder(suffix)
	}
	host, port, ok := r.Host.Name()
	if !ok || !netproxy.IsPaidHost(host) {
		return false
	}
	return policy.Decide(p, event.ProxyEvent(net.JoinHostPort(host, strconv.Itoa(port)), nil)).Allow
}

// credentialEnv gives a run given the flag the variables that env.credentials
// names, from asbx's own environment, and keeps them from any other run. It
// returns what the run says about them at the start, names only: a value is
// never printed, logged, or written.
func credentialEnv(p *policy.Policy, env map[string]string, open bool, lookup func(string) (string, bool)) string {
	if len(p.EnvCredentials) == 0 {
		return ""
	}
	if !open {
		for _, name := range p.EnvCredentials {
			delete(env, name)
		}
		return fmt.Sprintf("asbx: env.credentials names %s, which this run does not get: credentials pass only with %s\n", strings.Join(p.EnvCredentials, ", "), allowPaidFlag)
	}
	var given, missing []string
	for _, name := range p.EnvCredentials {
		if value, ok := lookup(name); ok && value != "" {
			env[name] = value
			given = append(given, name)
		} else {
			missing = append(missing, name)
		}
	}
	var b strings.Builder
	if len(given) > 0 {
		fmt.Fprintf(&b, "asbx: the run gets the credentials %s from env.credentials\n", strings.Join(given, ", "))
	}
	if len(missing) > 0 {
		fmt.Fprintf(&b, "asbx: env.credentials names %s, which asbx's environment does not set, so the run does not get it\n", strings.Join(missing, ", "))
	}
	return b.String()
}
