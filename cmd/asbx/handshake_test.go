package main

import (
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/netproxy"
)

// After the run, each reason of the handshake check gets one line that names
// its tunnels and says what to do.
func TestReportHandshakes(t *testing.T) {
	var b strings.Builder
	reportHandshakes(&b, []netproxy.Refusal{
		{Target: "www.example.com:443", Reason: netproxy.EncryptedSNI},
		{Target: "site.example:443", Reason: netproxy.OtherName, Name: "evil\x1b.example"},
		{Target: "cdn.example.com:443", Reason: netproxy.EncryptedSNI},
		{Target: "www.example.com:443", Reason: netproxy.EncryptedSNI},
		{Target: "git.example:443", Reason: netproxy.HelloTooSlow},
	})
	want := "asbx: the handshake check refused 2 tunnels (an encrypted client hello, whose server name cannot be checked): www.example.com:443; cdn.example.com:443. " +
		"Browsers send one even to a site that has no key for it, and Chromium 159 has no switch to stop it. Turn it off with the browser policy EncryptedClientHelloEnabled set to false (Chrome, Edge), or in Firefox with the policy DisableEncryptedClientHello or security.tls.ech.grease_probability set to 0.\n" +
		"asbx: the handshake check refused 1 tunnel (the server name is another host): site.example:443, naming \"evil\\x1b.example\". Allow that host by name if the task needs it.\n" +
		"asbx: the handshake check refused 1 tunnel (no whole client hello within 30 seconds): git.example:443.\n"
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
	b.Reset()
	if reportHandshakes(&b, nil); b.Len() != 0 {
		t.Errorf("nothing refused: %q", b.String())
	}
}
