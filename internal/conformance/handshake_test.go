package conformance

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// serveTLS answers TLS handshakes on a port of both loopback addresses, since
// localhost may resolve to either first, and returns the port.
func serveTLS(t *testing.T) string {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	if ln, err := tls.Listen("tcp", "[::1]:"+port, srv.TLS); err == nil {
		t.Cleanup(func() { ln.Close() })
		go http.Serve(ln, http.NotFoundHandler())
	}
	return port
}

// In a real run, the proxy lets through a TLS handshake that names the host
// of its tunnel and refuses one that names another, and the log, the trace,
// the report, and Decide agree. The tunnel here goes to a port other than
// 443, where a handshake is checked when the client begins with one; the
// proxy's tests cover port 443, where one is required.
func TestIntegrationProxyChecksTheHandshake(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	port := serveTLS(t)
	target := "localhost:" + port
	pf := w.policyFile(group{Policy: "version: 0\nextends: [base]\nnetwork: {allow: [\"" + target + "\"]}\n"})
	same, other := "tls "+target+" localhost", "tls "+target+" other.example"
	res, errOut, tr := w.fakeRun(asbx, fake, "run", []string{"--policy", pf, "--log", "all"}, same, other)
	if r := res[same]; !r.OK {
		t.Errorf("%s: %s", same, r.Error)
	}
	if r := res[other]; r.OK || !r.Denied {
		t.Errorf("%s: ok=%v denied=%v %s", other, r.OK, r.Denied, r.Error)
	}

	p := w.policy(pf)
	var refused []event.Event
	for _, e := range tr.Events() {
		if e.Kind != event.NetConnect || e.Target != target {
			continue
		}
		if d := policy.Decide(p, e); d.Allow != (e.Verdict == event.Allow) {
			t.Errorf("Decide says %v for %s %s %s", d.Allow, e.RawOp, e.Target, e.Verdict)
		}
		if e.RawOp == event.OpProxyHandshake {
			refused = append(refused, e)
		}
	}
	if len(refused) != 1 || refused[0].Verdict != event.Deny || refused[0].Count != 1 {
		t.Errorf("the trace's refused handshakes: %+v", refused)
	}

	lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
	var entries []accesslog.Entry
	for _, e := range lf.entries {
		if e.Op == event.OpProxyHandshake {
			entries = append(entries, e)
		}
	}
	if len(entries) != 1 || entries[0].By != "handshake check" || entries[0].ServerName != "other.example" || entries[0].Handshake != "the server name is another host" || entries[0].Target != target || entries[0].Differs {
		t.Errorf("the log's refused handshakes: %+v", entries)
	}
	if !strings.Contains(errOut, `asbx: the handshake check refused 1 tunnel (the server name is another host): `+target+`, naming other.example. Allow that host by name`) ||
		!strings.Contains(errOut, `the handshake check refused the tunnel; its line above`) {
		t.Errorf("the report does not name the refused handshake:\n%s", errOut)
	}
}
