package netproxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
)

// start runs a proxy whose "internet" is one test server: every public name
// resolves to 203.0.113.1, and dialing that address reaches the server.
func start(t *testing.T, upstream string, cfg Config, names map[string]string) (*Proxy, *http.Client) {
	t.Helper()
	cfg.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if a, ok := names[host]; ok {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
	}
	cfg.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !strings.HasPrefix(addr, "203.0.113.1:") {
			return nil, fmt.Errorf("test tried to dial %s", addr)
		}
		return new(net.Dialer).DialContext(ctx, network, upstream)
	}
	p, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	u, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", p.Port()))
	return p, &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
}

func get(c *http.Client, url string) (int, string) {
	resp, err := c.Get(url)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestPlainHTTPIsForwardedAndRecorded(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "host=%s path=%s proxyheader=%q", r.Host, r.URL.Path, r.Header.Get("Proxy-Connection"))
	}))
	defer up.Close()
	p, c := start(t, up.Listener.Addr().String(), Config{}, nil)
	code, body := get(c, "http://Site.Example/x")
	if code != 200 || !strings.Contains(strings.ToLower(body), "host=site.example path=/x") {
		t.Fatalf("got %d %q", code, body)
	}
	want := event.Record{RawOp: event.OpProxyConnect, Arg: "site.example:80", Verdict: event.Allow, Proc: "proxy", Count: 1}
	if r := p.Records(); len(r) != 1 || r[0] != want {
		t.Fatalf("records = %+v, want %+v", r, want)
	}
}

func TestConnectTunnels(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "through the tunnel") }))
	defer up.Close()
	p, _ := start(t, up.Listener.Addr().String(), Config{}, nil)
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT site.example:443 HTTP/1.1\r\nHost: site.example:443\r\n\r\n")
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	if !strings.HasPrefix(string(buf[:n]), "HTTP/1.1 200") {
		t.Fatalf("CONNECT answered %q", buf[:n])
	}
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: site.example\r\nConnection: close\r\n\r\n")
	rest, _ := io.ReadAll(conn)
	if !strings.Contains(string(rest), "through the tunnel") {
		t.Fatalf("tunnel returned %q", rest)
	}
	if r := p.Records(); len(r) != 1 || r[0].Arg != "site.example:443" {
		t.Fatalf("records = %+v", r)
	}
}

func TestRefusals(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("a refused request reached the server") }))
	defer up.Close()
	allow := func(target string) bool { return target != "blocked.example:80" }
	p, c := start(t, up.Listener.Addr().String(), Config{Allow: allow}, map[string]string{"rebind.example": "127.0.0.1", "lan.example": "192.168.1.1", "meta.example": "169.254.169.254"})
	for _, url := range []string{
		"http://blocked.example/",
		"http://rebind.example/", "http://lan.example/", "http://meta.example/",
		"http://127.0.0.1:1234/", "http://10.0.0.1/", "http://[::1]:80/", "http://[::ffff:127.0.0.1]/", "http://0.0.0.0/",
	} {
		// Requests to loopback skip an HTTP client's proxy, so send them raw.
		code, body := raw(t, p, url)
		if code != 403 {
			t.Errorf("%s: status %d %q, want 403", url, code, body)
		}
	}
	for _, r := range p.Records() {
		if r.Verdict != event.Deny {
			t.Errorf("%s recorded as %s", r.Arg, r.Verdict)
		}
	}
	_ = c
}

func raw(t *testing.T, p *Proxy, target string) (int, string) {
	t.Helper()
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	u, _ := url.Parse(target)
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, u.Host)
	b, _ := io.ReadAll(conn)
	var code int
	fmt.Sscanf(string(b), "HTTP/1.1 %d", &code)
	return code, string(b)
}

// The cost guard holds even when the policy allows everything.
func TestLocalAddresses(t *testing.T) {
	for text, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "10.1.2.3": true, "169.254.169.254": true, "fe80::1": true, "fd00::1": true, "100.64.0.1": true,
		"64:ff9b::7f00:1": true, "64:ff9b::a00:1": true, "::ffff:192.168.1.1": true,
		"192.0.2.7": false, "2001:db8::7": false, "64:ff9b::c000:207": false,
	} {
		if got := local(netip.MustParseAddr(text)); got != want {
			t.Errorf("%s: local = %v, want %v", text, got, want)
		}
	}
}

// With IPv6, this machine and its neighbors have public addresses.
func TestNetworksOfThisMachineAreLocal(t *testing.T) {
	_, n, err := net.ParseCIDR("2001:db8:1:2::5/64")
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]bool{"2001:db8:1:2::5": true, "2001:db8:1:2::99": true, "2001:db8:1:3::5": false} {
		if got := attached(netip.MustParseAddr(text), []net.Addr{n}); got != want {
			t.Errorf("%s: attached = %v, want %v", text, got, want)
		}
	}
	for _, n := range interfaces() {
		if !local(netip.MustParsePrefix(n.String()).Addr()) {
			t.Error("an address of this machine counts as public")
		}
	}
}

func TestPaidHostsAreAlwaysRefused(t *testing.T) {
	p, _ := start(t, "127.0.0.1:1", Config{Allow: func(string) bool { return true }, AllowLiteral: func(string) bool { return true }}, nil)
	for _, h := range []string{"api.anthropic.com", "API.Anthropic.com.", "api.openai.com", "us-east5-aiplatform.googleapis.com", "bedrock-runtime.us-east-1.amazonaws.com"} {
		if code, _ := raw(t, p, "http://"+h+"/"); code != 403 {
			t.Errorf("%s: status %d, want 403", h, code)
		}
	}
	if n := len(p.Paid()); n != 5 {
		t.Errorf("%d paid attempts recorded, want 5", n)
	}
	for _, h := range []string{"opencode.ai", "storage.googleapis.com", "notopenai.com", "s3.amazonaws.com"} {
		if IsPaidHost(h) {
			t.Errorf("%s is treated as a paid provider", h)
		}
	}
}

// With AllowPaid, a paid host is decided by the policy like any other: it
// passes only where Allow says so. The test's "internet" is a local server.
func TestAllowPaidLeavesThePolicyToDecide(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "reached "+r.Host) }))
	defer up.Close()
	allow := func(target string) bool { return target == "api.anthropic.com:80" }
	p, _ := start(t, up.Listener.Addr().String(), Config{Allow: allow, AllowPaid: true}, nil)
	if code, body := raw(t, p, "http://api.anthropic.com/"); code != 200 || !strings.Contains(body, "reached api.anthropic.com") {
		t.Errorf("allowed paid host: status %d %q, want 200", code, body)
	}
	if code, _ := raw(t, p, "http://api.openai.com/"); code != 403 {
		t.Errorf("paid host the policy does not allow: status %d, want 403", code)
	}
	if paid := p.Paid(); len(paid) > 0 {
		t.Errorf("recorded as refused by the cost guard: %v", paid)
	}
	want := []event.Record{
		{RawOp: event.OpProxyConnect, Arg: "api.anthropic.com:80", Verdict: event.Allow, Proc: "proxy", Count: 1},
		{RawOp: event.OpProxyConnect, Arg: "api.openai.com:80", Verdict: event.Deny, Proc: "proxy", Count: 1},
	}
	if got := p.Records(); !slices.Equal(got, want) {
		t.Errorf("records = %+v, want %+v", got, want)
	}

	// The same policy without AllowPaid: the guard refuses before the policy
	// is asked.
	q, _ := start(t, up.Listener.Addr().String(), Config{Allow: allow}, nil)
	if code, _ := raw(t, q, "http://api.anthropic.com/"); code != 403 {
		t.Errorf("without AllowPaid: status %d, want 403", code)
	}
	if paid := q.Paid(); !slices.Equal(paid, []string{"api.anthropic.com:80"}) {
		t.Errorf("without AllowPaid, refused by the cost guard: %v", paid)
	}
}

func TestPaidUnder(t *testing.T) {
	for domain, want := range map[string]bool{
		"anthropic.com": true, "com": true, "ai": true, "googleapis.com": true, "amazonaws.com": true,
		"us-east-1.amazonaws.com": true, "aiplatform.googleapis.com": true, "Anthropic.COM.": true,
		"example.com": false, "github.com": false, "storage.googleapis.com": false, "org": false, "opencode.ai": false,
	} {
		if got := PaidUnder(domain); got != want {
			t.Errorf("PaidUnder(%q) = %v, want %v", domain, got, want)
		}
	}
}
