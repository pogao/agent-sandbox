package policy

import (
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
)

// network.not_tls names single hosts, as the proxy compares them.
func TestNotTLS(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nnetwork: {allow: [ssh.github.com, example.com], not_tls: [SSH.GitHub.com., 'plain.example:443']}\n")
	for host, want := range map[string]bool{"ssh.github.com": true, "SSH.github.com.": true, "plain.example": true, "github.com": false, "example.com": false, "a.ssh.github.com": false} {
		if got := p.NotTLSHost(host); got != want {
			t.Errorf("%s: %v", host, got)
		}
	}
	if !strings.Contains(Describe(p), "These hosts may carry something other than TLS on port 443: SSH.GitHub.com., plain.example:443") {
		t.Errorf("describe: %s", Describe(p))
	}
	// It allows nothing by itself.
	if d := Decide(load(t, "version: 0\nextends: [base]\nnetwork: {not_tls: [plain.example]}\n"), event.ProxyEvent("plain.example:443", nil)); d.Allow {
		t.Errorf("not_tls allowed a host: %+v", d)
	}
	for bad, msg := range map[string]string{"*": "network.not_tls", "*.example.com": "network.not_tls", "example.com:22": "network.not_tls", "192.0.2.1": "network.not_tls",
		"[2001:db8::1]": "network.not_tls", "localhost:443": "network.not_tls", "unix:/tmp/x": "whole hosts", "https://example.com": "scheme"} {
		if _, err := tryLoad(t, "version: 0\nextends: [base]\nnetwork: {not_tls: ['"+bad+"']}\n"); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// A refused handshake is refused whatever the policy says of its host.
func TestDecideHandshake(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nnetwork: {allow: ['*', example.com], not_tls: [example.com]}\n")
	e := event.ProxyEvent("example.com:443", nil)
	e.RawOp, e.Verdict = event.OpProxyHandshake, event.Deny
	d := Decide(p, e)
	if d.Allow || d.Reason != ByFloor || d.Origin.File != "built-in handshake check" || !strings.Contains(d.Note, "network.not_tls") {
		t.Errorf("%+v", d)
	}
}
