package main

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/lint"
	"github.com/pogao/agent-sandbox/internal/netproxy"
)

// reportHandshakes says, after the run, why the handshake check refused each
// tunnel it refused, and what to do about it.
func reportHandshakes(w io.Writer, refused []netproxy.Refusal) {
	var reasons, entries []string // entries for network.encrypted_hello
	byReason := map[string][]string{}
	for _, r := range refused {
		if _, ok := byReason[r.Reason]; !ok {
			reasons = append(reasons, r.Reason)
		}
		if r.Reason == netproxy.EncryptedSNI {
			entry := strings.TrimSuffix(r.Target, ":443")
			if !slices.Contains(entries, entry) {
				entries = append(entries, entry)
			}
		}
		what := accesslog.Show(r.Target)
		if r.Name != "" {
			what += ", naming " + accesslog.Show(r.Name)
		}
		if !slices.Contains(byReason[r.Reason], what) {
			byReason[r.Reason] = append(byReason[r.Reason], what)
		}
	}
	for _, reason := range reasons {
		tunnels := byReason[reason]
		n := "1 tunnel"
		if len(tunnels) > 1 {
			n = fmt.Sprintf("%d tunnels", len(tunnels))
		}
		advice := handshakeAdvice[reason]
		if reason == netproxy.EncryptedSNI {
			advice = fmt.Sprintf("If the task needs it, list %s under network.encrypted_hello. %s", quoted(entries), lint.EncryptedHelloRisk)
		}
		fmt.Fprintln(w, strings.TrimSpace(fmt.Sprintf("asbx: the handshake check refused %s (%s): %s. %s", n, reason, strings.Join(tunnels, "; "), advice)))
	}
}

// quoted joins entries as they go in a policy, each shown so that it does
// nothing to a terminal.
func quoted(entries []string) string {
	var out []string
	for _, e := range entries {
		out = append(out, accesslog.Show(e))
	}
	return strings.Join(out, ", ")
}

// handshakeAdvice says what to do about each reason of the handshake check.
var handshakeAdvice = map[string]string{
	netproxy.OtherName: "Allow that host by name if the task needs it.",
	netproxy.NoName:    "Port 443 of a host name needs a handshake that names the host.",
	netproxy.NotTLS:    "A host whose port 443 carries something other than TLS goes under network.not_tls.",
}
