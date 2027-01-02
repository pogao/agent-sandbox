package generate

import (
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/lint"
)

// A host reached with an encrypted client hello while recording is proposed
// for network.allow, and put forward for network.encrypted_hello as something
// to review, never written into the draft. So is one that a run refused.
func TestEncryptedHelloIsPutForward(t *testing.T) {
	proxy := func(op, target string) event.Record {
		return event.Record{RawOp: op, Arg: target, Verdict: event.Allow, Proc: "proxy", Count: 1}
	}
	trace := observed(`read ${workspace}/x`)
	trace.Records = append(trace.Records,
		proxy(event.OpProxyConnect, "www.example.com:443"), proxy(event.OpProxyEncryptedHello, "www.example.com:443"),
		proxy(event.OpProxyConnect, "docs.example.com:8443"), proxy(event.OpProxyEncryptedHello, "docs.example.com:8443"),
		proxy(event.OpProxyConnect, "fronted.example.com:443"), proxy(event.OpProxyHandshakeSeen, "fronted.example.com:443"))
	d := draft(t, setting("default"), trace)
	rules := rulesOf(d.Rules)
	for _, want := range []string{"net www.example.com", "net docs.example.com:8443", "net fronted.example.com"} {
		if !slices.Contains(rules, want) {
			t.Errorf("rules %q lack %s", rules, want)
		}
	}
	if strings.Contains(d.YAML(), "encrypted_hello") {
		t.Errorf("the draft lists it:\n%s", d.YAML())
	}
	got := noteItems(d.Notes, "Tunnels with an encrypted client hello")
	if len(got) != 2 || !strings.HasPrefix(got[0], "connect to docs.example.com:8443: list docs.example.com:8443 under network.encrypted_hello") ||
		!strings.HasPrefix(got[1], "connect to www.example.com:443: list www.example.com under network.encrypted_hello") {
		t.Errorf("notes: %q", got)
	}
	if !strings.Contains(d.Review(), lint.EncryptedHelloRisk) {
		t.Errorf("the review does not say what the entry opens:\n%s", d.Review())
	}
	if got := noteItems(d.Notes, "Tunnels whose handshake"); len(got) != 1 || !strings.HasPrefix(got[0], "connect to fronted.example.com:443") {
		t.Errorf("handshake notes: %q", got)
	}

	run := enforced(`read ${workspace}/x`)
	run.Records = append(run.Records, proxy(event.OpProxyConnect, "www.example.com:443"),
		event.Record{RawOp: event.OpProxyEncryptedHello, Arg: "www.example.com:443", Verdict: event.Deny, Proc: "proxy", Count: 1})
	const p = "version: 0\nextends: [base]\nfilesystem: {read: ['${workspace}/**']}\nnetwork: {allow: [www.example.com]"
	adv := suggest(t, p+"}\n", setting("default"), run)
	if got := noteItems(adv.Notes, "Tunnels with an encrypted client hello"); len(got) != 1 || !strings.HasPrefix(got[0], "connect to www.example.com:443 (denied): list www.example.com under network.encrypted_hello") {
		t.Errorf("suggest: %q", got)
	}
	if len(adv.Suggestions) != 0 {
		t.Errorf("suggest proposed %d rules", len(adv.Suggestions))
	}
	// Once the host is listed, nothing is left to say.
	if adv := suggest(t, p+", encrypted_hello: [www.example.com]}\n", setting("default"), run); len(adv.Notes) != 0 {
		t.Errorf("listed: %+v", adv.Notes)
	}
}
