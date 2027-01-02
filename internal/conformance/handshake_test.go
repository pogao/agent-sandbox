package conformance

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/echtest"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// serveTLS answers TLS handshakes on a port of both loopback addresses, since
// localhost may resolve to either first, and returns the port. It takes an
// encrypted client hello whose outer name is ech.localhost or front.example.
func serveTLS(t *testing.T) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{EncryptedClientHelloKeys: echtest.ServerKeys("ech.localhost", "front.example")}
	srv.StartTLS()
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

// In a real run, the proxy refuses an encrypted client hello, and says after
// the run which entry of network.encrypted_hello would let it through. With
// that entry, it lets one through whose outer name is the host, whatever the
// inner one names, and still refuses another outer name. The log, the trace,
// and Decide agree. An outer name needs a dot, so the host is ech.localhost,
// which leads to this machine as localhost does.
func TestIntegrationProxyEncryptedHello(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	port := serveTLS(t)
	target := "ech.localhost:" + port
	ech, inner, front := "tls "+target+" ech.localhost ech.localhost", "tls "+target+" other.example ech.localhost", "tls "+target+" ech.localhost front.example"
	for _, c := range []struct {
		name, listed string
		ops          map[string]bool // whether each goes through
	}{
		{"not listed", "", map[string]bool{ech: false}},
		{"listed", ", encrypted_hello: [\"" + target + "\"]", map[string]bool{ech: true, inner: true, front: false}},
	} {
		t.Run(c.name, func(t *testing.T) {
			pf := w.policyFile(group{Policy: "version: 0\nextends: [base]\nnetwork: {allow: [\"" + target + "\"]" + c.listed + "}\n"})
			var ops []string
			for op := range c.ops {
				ops = append(ops, op)
			}
			res, errOut, tr := w.fakeRun(asbx, fake, "run", []string{"--policy", pf, "--log", "all"}, ops...)
			for op, ok := range c.ops {
				if r := res[op]; r.OK != ok || !ok && !r.Denied {
					t.Errorf("%s: ok=%v denied=%v %s", op, r.OK, r.Denied, r.Error)
				}
			}
			p := w.policy(pf)
			found := map[string]event.Verdict{}
			for _, e := range tr.Events() {
				if e.Kind != event.NetConnect || e.Target != target {
					continue
				}
				if d := policy.Decide(p, e); d.Allow != (e.Verdict == event.Allow) {
					t.Errorf("Decide says %v for %s %s %s", d.Allow, e.RawOp, e.Target, e.Verdict)
				}
				found[e.RawOp] = e.Verdict
			}
			lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
			var echs []accesslog.Entry
			for _, e := range lf.entries {
				if e.Op == event.OpProxyEncryptedHello {
					echs = append(echs, e)
					if e.Differs || e.ServerName != "ech.localhost" || e.Handshake != "an encrypted client hello, whose server name cannot be checked" {
						t.Errorf("the log: %+v", e)
					}
				}
			}
			if c.listed == "" {
				if found[event.OpProxyEncryptedHello] != event.Deny || len(echs) != 1 || echs[0].Verdict != event.Deny {
					t.Errorf("trace %v, log %+v", found, echs)
				}
				if !strings.Contains(errOut, "If the task needs it, list "+target+" under network.encrypted_hello. A client can then reach any site") {
					t.Errorf("the report does not name the entry:\n%s", errOut)
				}
				return
			}
			if found[event.OpProxyEncryptedHello] != event.Allow || found[event.OpProxyHandshake] != event.Deny || len(echs) != 2 || echs[0].Verdict != event.Allow {
				t.Errorf("trace %v, log %+v", found, echs)
			}
			if !strings.Contains(errOut, "(the server name is another host): "+target+", naming front.example.") {
				t.Errorf("the report does not name the other outer name:\n%s", errOut)
			}
		})
	}
}
