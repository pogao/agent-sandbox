package policy

import (
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
)

// network.encrypted_hello names single hosts, each with its port, as the proxy
// compares them with the target of a tunnel.
func TestEncryptedHello(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nnetwork: {allow: [www.example.com, 'dev.example:8443'], encrypted_hello: [WWW.Example.com., 'dev.example:8443', 'localhost:9443']}\n")
	for target, want := range map[string]bool{"www.example.com:443": true, "WWW.EXAMPLE.COM.:443": true, "dev.example:8443": true, "localhost:9443": true,
		"www.example.com:8443": false, "dev.example:443": false, "example.com:443": false, "a.www.example.com:443": false, "www.example.com": false} {
		if got := p.EncryptedHelloTarget(target); got != want {
			t.Errorf("%s: %v", target, got)
		}
	}
	if !strings.Contains(Describe(p), "These hosts may get an encrypted client hello, whose real server name asbx cannot see: WWW.Example.com., dev.example:8443, localhost:9443") {
		t.Errorf("describe: %s", Describe(p))
	}
	for bad, msg := range map[string]string{"*": "network.encrypted_hello", "*.example.com": "network.encrypted_hello", "192.0.2.1": "network.encrypted_hello",
		"[2001:db8::1]:443": "network.encrypted_hello", "localhost:*": "network.encrypted_hello", "localhost": "loopback entry needs a port", "unix:/tmp/x": "whole hosts", "https://example.com": "scheme"} {
		if _, err := tryLoad(t, "version: 0\nextends: [base]\nnetwork: {encrypted_hello: ['"+bad+"']}\n"); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// A tunnel with an encrypted hello is refused unless network.encrypted_hello
// lists its host and port; a listed one is decided as any tunnel to its host.
// A handshake that observe let through is decided as a run decides it.
func TestDecideEncryptedHello(t *testing.T) {
	ech := func(target string, v event.Verdict) event.Event {
		e := event.ProxyEvent(target, nil)
		e.RawOp, e.Verdict = event.OpProxyEncryptedHello, v
		return e
	}
	open := load(t, "version: 0\nextends: [base]\nnetwork: {allow: [www.example.com, docs.example.com], encrypted_hello: [www.example.com, docs.example.com, 'unlisted.example']}\n")
	closed := load(t, "version: 0\nextends: [base]\nnetwork: {allow: [www.example.com]}\n")
	for _, c := range []struct {
		name   string
		p      *Policy
		target string
		allow  bool
		reason Reason
	}{
		{"listed and allowed", open, "www.example.com:443", true, ByAllow},
		{"listed, not allowed", open, "unlisted.example:443", false, ByDefault},
		{"listed, on another port", open, "www.example.com:8443", false, ByDefault},
		{"not listed", closed, "www.example.com:443", false, ByDefault},
	} {
		for _, v := range []event.Verdict{event.Allow, event.Deny} {
			d := Decide(c.p, ech(c.target, v))
			if d.Allow != c.allow || d.Reason != c.reason {
				t.Errorf("%s (%s): %+v", c.name, v, d)
			}
		}
	}
	if d := Decide(closed, ech("www.example.com:443", event.Deny)); !strings.Contains(d.Note, "network.encrypted_hello") {
		t.Errorf("the note: %q", d.Note)
	}
	seen := event.ProxyEvent("www.example.com:443", nil)
	seen.RawOp, seen.Verdict = event.OpProxyHandshakeSeen, event.Allow
	if d := Decide(open, seen); d.Allow || d.Reason != ByFloor || d.Origin.File != "built-in handshake check" {
		t.Errorf("seen: %+v", d)
	}
}
