package main

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/netproxy"
)

// reportHandshakes says, after the run, why the handshake check refused each
// tunnel it refused, and what to do about it.
func reportHandshakes(w io.Writer, refused []netproxy.Refusal) {
	var reasons []string
	byReason := map[string][]string{}
	for _, r := range refused {
		if _, ok := byReason[r.Reason]; !ok {
			reasons = append(reasons, r.Reason)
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
		fmt.Fprintln(w, strings.TrimSpace(fmt.Sprintf("asbx: the handshake check refused %s (%s): %s. %s", n, reason, strings.Join(tunnels, "; "), handshakeAdvice[reason])))
	}
}

// handshakeAdvice says what to do about each reason of the handshake check.
var handshakeAdvice = map[string]string{
	netproxy.OtherName:    "Allow that host by name if the task needs it.",
	netproxy.NoName:       "Port 443 of a host name needs a handshake that names the host.",
	netproxy.EncryptedSNI: "Browsers send one even to a site that has no key for it, and Chromium 159 has no switch to stop it. Turn it off with the browser policy EncryptedClientHelloEnabled set to false (Chrome, Edge), or in Firefox with the policy DisableEncryptedClientHello or security.tls.ech.grease_probability set to 0.",
	netproxy.NotTLS:       "A host whose port 443 carries something other than TLS goes under network.not_tls.",
}
