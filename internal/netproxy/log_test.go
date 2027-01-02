package netproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/event"
)

// entries collects what a proxy logs.
type entries struct {
	mu   sync.Mutex
	list []accesslog.Entry
}

func (e *entries) add(x accesslog.Entry) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, x)
}

// wait returns the entries once there are n of them.
func (e *entries) wait(t *testing.T, n int) []accesslog.Entry {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		e.mu.Lock()
		got := append([]accesslog.Entry(nil), e.list...)
		e.mu.Unlock()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d entries, want %d: %+v", len(got), n, got)
		}
	}
}

// send sends a request as it is written and returns the status line.
func send(t *testing.T, p *Proxy, request string) string {
	t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, request)
	line, _ := bufio.NewReader(c).ReadString('\n')
	return line
}

const marker = "SECRET-MARKER-7f3a"

// The query and the user information of a URL often carry a token; neither
// reaches the log in either of the proxy's paths.
func TestLogHoldsNoQueryOrUserInformation(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "body") }))
	defer up.Close()
	var got entries
	p, _ := start(t, up.Listener.Addr().String(), Config{Log: got.add, Allow: func(target string) bool { return !strings.HasPrefix(target, "denied.") }}, nil)

	requests := []string{
		"GET http://user:" + marker + "@site.example/a/b%20c?token=" + marker + "#" + marker + " HTTP/1.1\r\nHost: site.example\r\n\r\n",
		"GET http://site.example/p#" + marker + "?x=" + marker + " HTTP/1.1\r\nHost: site.example\r\n\r\n",
		"GET http://site.example/a%3Fb/c%2Fd%23e?q=" + marker + " HTTP/1.1\r\nHost: site.example\r\n\r\n",
		// A URL without a path: a slash in its query starts no path.
		"GET http://site.example?next=/account/" + marker + " HTTP/1.1\r\nHost: site.example\r\n\r\n",
		"GET http://u:" + marker + "@site.example?x=/" + marker + " HTTP/1.1\r\nHost: site.example\r\n\r\n",
		"GET http://site.example?token=" + marker + "/after-slash HTTP/1.1\r\nHost: site.example\r\n\r\n",
		// A fragment where the authority or the path ends, whatever the
		// proxy answers.
		"GET http://site.example#" + marker + "/x HTTP/1.1\r\nHost: site.example\r\n\r\n",
		"GET http://site.example/a#" + marker + "?q/" + marker + " HTTP/1.1\r\nHost: site.example\r\n\r\n",
		"CONNECT user:" + marker + "@site.example:443 HTTP/1.1\r\nHost: site.example:443\r\n\r\n",
		"GET http://user:" + marker + "@denied.example/x?token=" + marker + " HTTP/1.1\r\nHost: denied.example\r\n\r\n",
		"CONNECT user:" + marker + "@denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n",
	}
	for _, r := range requests {
		send(t, p, r)
	}
	list := got.wait(t, 11)
	data, _ := json.Marshal(list)
	if strings.Contains(string(data), marker) {
		t.Errorf("the log holds the marker:\n%s", data)
	}
	first := list[0]
	if first.Kind != accesslog.KindHTTP || first.URL != "http://site.example:80/a/b%20c" || first.QueryBytes != len("token="+marker+"#"+marker) || first.Method != "GET" || first.Status != 200 {
		t.Errorf("first request: %+v", first)
	}
	if list[1].URL != "http://site.example:80/p" || list[1].QueryBytes != len("x="+marker) {
		t.Errorf("a fragment is cut with what follows: %+v", list[1])
	}
	// The path is logged as it was sent: an escaped "?", "/", or "#" is not
	// taken for what it stands for.
	if list[2].URL != "http://site.example:80/a%3Fb/c%2Fd%23e" || list[2].QueryBytes != len("q="+marker) {
		t.Errorf("escapes in the path: %+v", list[2])
	}
	var urls []string
	for _, e := range list {
		urls = append(urls, e.URL)
	}
	if n := strings.Count(strings.Join(urls, " ")+" ", "http://site.example:80 "); n != 3 || !slices.Contains(urls, "http://site.example:80/a") {
		t.Errorf("URLs without a path, or with a fragment: %q", urls)
	}
	for _, e := range list {
		if strings.Contains(e.Target, "user") {
			t.Errorf("user information in the target: %+v", e)
		}
	}
}

func TestLogPlainHTTP(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		io.WriteString(w, strings.Repeat("x", 1000))
	}))
	defer up.Close()
	var got entries
	_, c := start(t, up.Listener.Addr().String(), Config{Log: got.add, Allow: func(target string) bool { return target != "no.example:80" }}, nil)
	before := time.Now()
	get(c, "http://Site.Example/x")
	get(c, "http://no.example/y")
	get(c, "http://api.anthropic.com/v1")
	list := got.wait(t, 3)
	ok, no, paid := list[0], list[1], list[2]
	if ok.Src != accesslog.Proxy || ok.Kind != accesslog.KindHTTP || ok.Target != "site.example:80" || ok.Verdict != event.Allow || ok.Op != event.OpProxyConnect ||
		ok.Status != http.StatusTeapot || ok.Received < 1000 || ok.Sent == 0 || ok.Conn != 1 || ok.T.Before(before) {
		t.Errorf("allowed: %+v", ok)
	}
	if no.Verdict != event.Deny || no.Status != http.StatusForbidden || no.Sent != 0 || no.Received != 0 || no.URL != "http://no.example:80/y" || no.Conn != 2 {
		t.Errorf("denied: %+v", no)
	}
	if paid.Verdict != event.Deny || paid.Op != event.OpProxyPaid {
		t.Errorf("paid: %+v", paid)
	}
	for i := 1; i < len(list); i++ {
		if list[i].T.Before(list[i-1].T) {
			t.Errorf("entry %d is older than the one before", i)
		}
	}
}

// A tunnel gets a line for the decision, and one when it closes with what went
// through it, counted exactly.
func TestLogTunnel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		io.ReadFull(c, make([]byte, 5))
		io.WriteString(c, "world!!")
		c.Close()
	}()
	var got entries
	// The bytes are not TLS, which port 443 of a listed host may carry.
	p, _ := start(t, ln.Addr().String(), Config{Log: got.add, Allow: func(target string) bool { return target != "no.example:443" }, NotTLS: anyHost}, nil)
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()))
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "CONNECT site.example:443 HTTP/1.1\r\nHost: site.example:443\r\n\r\n")
	br := bufio.NewReader(c)
	if line, _ := br.ReadString('\n'); !strings.Contains(line, "200") {
		t.Fatalf("CONNECT answered %q", line)
	}
	br.ReadString('\n')
	io.WriteString(c, "hello")
	rest, _ := io.ReadAll(br)
	c.Close()
	if string(rest) != "world!!" {
		t.Fatalf("through the tunnel: %q", rest)
	}
	if line := send(t, p, "CONNECT no.example:443 HTTP/1.1\r\nHost: no.example:443\r\n\r\n"); !strings.Contains(line, "403") {
		t.Fatalf("refused CONNECT answered %q", line)
	}
	list := got.wait(t, 3)
	open, closed, no := list[0], list[1], list[2]
	if open.Kind != "net.connect" || open.Target != "site.example:443" || open.Verdict != event.Allow || open.Conn != 1 {
		t.Errorf("open: %+v", open)
	}
	if closed.Kind != accesslog.KindClose || closed.Conn != 1 || closed.Target != "site.example:443" || closed.Sent != 5 || closed.Received != 7 || closed.Status != 200 || closed.Verdict != "" {
		t.Errorf("close: %+v", closed)
	}
	if no.Kind != "net.connect" || no.Verdict != event.Deny || no.Conn != 2 {
		t.Errorf("refused: %+v", no)
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(got.wait(t, 3)); n != 3 {
		t.Errorf("a refused tunnel has %d lines, want its decision only", n-2)
	}
}

// A client that goes away while the proxy still dials the host: the dial ends
// after the request has, and the bytes of the connection it made are read
// without a race (go test -race).
func TestForwardWhenTheDialEndsLate(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "body") }))
	defer up.Close()
	var got entries
	cfg := Config{Log: got.add}
	cfg.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
	}
	dialed := make(chan struct{})
	cfg.dial = func(_ context.Context, network, _ string) (net.Conn, error) {
		defer close(dialed)
		time.Sleep(150 * time.Millisecond)
		return net.Dial(network, up.Listener.Addr().String())
	}
	p, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()))
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "GET http://site.example/x HTTP/1.1\r\nHost: site.example\r\n\r\n")
	time.Sleep(30 * time.Millisecond)
	c.Close()
	e := got.wait(t, 1)[0]
	if e.Kind != accesslog.KindHTTP || e.Status != http.StatusBadGateway {
		t.Errorf("%+v", e)
	}
	<-dialed
	time.Sleep(50 * time.Millisecond)
}

// Close ends every open tunnel and request and waits for their handlers, so
// that each has logged the bytes that went through it before Close returns.
func TestCloseLogsOpenConnections(t *testing.T) {
	hold := make(chan struct{})
	defer close(hold)
	tunnelHost, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnelHost.Close()
	go func() {
		c, err := tunnelHost.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.ReadFull(c, make([]byte, 5))
		io.WriteString(c, "world")
		<-hold
	}()
	answered := make(chan struct{})
	webHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "part")
		w.(http.Flusher).Flush()
		close(answered)
		select {
		case <-hold:
		case <-r.Context().Done():
		}
	}))
	defer webHost.Close()

	var got entries
	cfg := Config{Log: got.add, NotTLS: anyHost}
	cfg.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
	}
	cfg.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasSuffix(addr, ":443") {
			return new(net.Dialer).DialContext(ctx, network, tunnelHost.Addr().String())
		}
		return new(net.Dialer).DialContext(ctx, network, webHost.Listener.Addr().String())
	}
	p, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dial := func() (net.Conn, *bufio.Reader) {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()))
		if err != nil {
			t.Fatal(err)
		}
		return c, bufio.NewReader(c)
	}
	tunnel, tr := dial()
	defer tunnel.Close()
	io.WriteString(tunnel, "CONNECT site.example:443 HTTP/1.1\r\nHost: site.example:443\r\n\r\n")
	tr.ReadString('\n')
	tr.ReadString('\n')
	io.WriteString(tunnel, "hello")
	io.ReadFull(tr, make([]byte, 5))
	got.wait(t, 1)
	web, _ := dial()
	defer web.Close()
	io.WriteString(web, "GET http://site.example/x HTTP/1.1\r\nHost: site.example\r\n\r\n")
	<-answered
	time.Sleep(100 * time.Millisecond) // for the proxy to read the answer so far

	p.Close()
	got.mu.Lock()
	list := append([]accesslog.Entry(nil), got.list...)
	got.mu.Unlock()
	var closed, request *accesslog.Entry
	for i, e := range list {
		switch e.Kind {
		case accesslog.KindClose:
			closed = &list[i]
		case accesslog.KindHTTP:
			request = &list[i]
		}
	}
	if closed == nil || closed.Conn != 1 || closed.Sent != 5 || closed.Received != 5 {
		t.Errorf("the open tunnel's closing line: %+v", closed)
	}
	if request == nil || request.Conn != 2 || request.Sent == 0 || request.Received == 0 || request.Status != http.StatusOK {
		t.Errorf("the open request's line: %+v", request)
	}
	if n := p.Running(); n != 0 {
		t.Errorf("%d requests still handled", n)
	}
}

// Close waits only so long; what it did not see end is counted, since its last
// line comes too late for the log.
func TestCloseCountsWhatDidNotEnd(t *testing.T) {
	release, dialing := make(chan struct{}), make(chan struct{})
	defer close(release)
	var got entries
	cfg := Config{Log: got.add, closeWait: 100 * time.Millisecond}
	cfg.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
	}
	cfg.dial = func(context.Context, string, string) (net.Conn, error) {
		close(dialing)
		<-release // a dial that does not heed its context
		return nil, errors.New("released")
	}
	p, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "CONNECT site.example:443 HTTP/1.1\r\nHost: site.example:443\r\n\r\n")
	<-dialing
	closed := make(chan struct{})
	go func() {
		p.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close waits for a request that does not end")
	}
	if n := p.Running(); n != 1 {
		t.Errorf("Running says %d, want 1", n)
	}
}

// Every way a request target can be written: what is logged, if anything, and
// that no part of the query, the user information, or a fragment is. want ""
// means the proxy refuses the request before deciding it, so nothing is
// logged.
func TestLogRequestTargetForms(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "body") }))
	defer up.Close()
	m := marker
	for _, c := range []struct{ target, want string }{
		// No path: the authority ends at "?" or "#", and what follows is not a
		// path, whatever slashes it holds.
		{"http://site.example?next=/account/" + m, "http://site.example:80"},
		{"http://u:" + m + "@site.example?x=/" + m, "http://site.example:80"},
		{"http://site.example?token=" + m + "/after-slash", "http://site.example:80"},
		{"http://site.example#" + m + "/x", ""},
		{"http://site.example#frag/x", ""},
		{"http://site.example", "http://site.example:80"},
		{"http://site.example?", "http://site.example:80"},
		{"http://site.example:8080?q=/" + m, "http://site.example:8080"},
		// A path, with what may follow it.
		{"http://site.example/a#" + m + "?q/" + m, "http://site.example:80/a"},
		{"http://site.example/a#frag?q/z", "http://site.example:80/a"},
		{"http://site.example/a?b=/" + m + "#" + m, "http://site.example:80/a"},
		{"http://site.example/", "http://site.example:80/"},
		{"http://site.example//x", "http://site.example:80//x"},
		{"http://site.example/a;jsessionid=kept/b", "http://site.example:80/a;jsessionid=kept/b"},
		{"http://site.example/a%3Fb%23c%2Fd", "http://site.example:80/a%3Fb%23c%2Fd"},
		{"HTTP://Site.Example/Up", "http://site.example:80/Up"},
		{"http://[2001:db8::1]:8080/v6?q=/" + m, "http://[2001:db8::1]:8080/v6"},
		{"http://u:" + m + "@site.example:81/p?q=" + m, "http://site.example:81/p"},
		// User information that holds "/", "?", or "#" ends the authority
		// there, as Go reads it: the host is what comes before, and the rest
		// is a path of that host, or a query, or nothing.
		{"http://u?" + m + "@site.example/p", "http://u:80"},
		{"http://site.example:80@other.example/x?" + m, "http://other.example:80/x"},
		{"http://" + m + "@site.example", "http://site.example:80"},
		{"http://site.example?#" + m, "http://site.example:80"},
		{"http://site.example\\" + m + "/x", ""},
		{"http://site%2Eexample/x", ""},
		{"http://site.example/%zz", ""},
		// Refused before a decision.
		{"/origin-form", ""},
		{"site.example:80", ""},
		{"*", ""},
		{"//site.example/x", ""},
		{"http:/site.example/x", ""},
		{"http:site.example/x", ""},
		{"https://site.example/x", ""},
		{"ftp://site.example/x", ""},
		{"http://site.example:0/x", ""},
		{"http://site.example:99999/x", ""},
		{"http://:80/x", ""},
	} {
		var got entries
		p, _ := start(t, up.Listener.Addr().String(), Config{Log: got.add}, nil)
		status := send(t, p, "GET "+c.target+" HTTP/1.1\r\nHost: site.example\r\n\r\n")
		if c.want == "" {
			time.Sleep(50 * time.Millisecond)
		} else {
			got.wait(t, 1)
		}
		got.mu.Lock()
		list := append([]accesslog.Entry(nil), got.list...)
		got.mu.Unlock()
		data, _ := json.Marshal(list)
		if strings.Contains(string(data), m) {
			t.Errorf("%s: the log holds the marker: %s", c.target, data)
		}
		switch {
		case c.want == "" && len(list) != 0:
			t.Errorf("%s (%q): logged %+v, want nothing", c.target, strings.TrimSpace(status), list)
		case c.want != "" && (len(list) != 1 || list[0].URL != c.want):
			t.Errorf("%s (%q): logged %+v, want %s", c.target, strings.TrimSpace(status), list, c.want)
		}
		p.Close()
	}
}

// A CONNECT target is a host and a port; whatever else is written with it
// is not logged.
func TestLogConnectTargetForms(t *testing.T) {
	m := marker
	for _, c := range []struct{ target, want string }{
		{"site.example:443", "site.example:443"},
		{"u:" + m + "@site.example:443", "site.example:443"},
		{"site.example:443?x=/" + m, "site.example:443"},
		{"site.example:443/" + m + "#" + m, "site.example:443"},
		{"Site.Example.:8443", "site.example:8443"},
		{"[2001:db8::1]:443", "[2001:db8::1]:443"},
		{"site.example", "site.example:443"},
		{"site.example:0", ""},
		// Go takes the Host header for a CONNECT to a path.
		{"/" + m, "x:443"},
	} {
		var got entries
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p, _ := start(t, ln.Addr().String(), Config{Log: got.add}, nil)
		status := send(t, p, "CONNECT "+c.target+" HTTP/1.1\r\nHost: x\r\n\r\n")
		time.Sleep(50 * time.Millisecond)
		p.Close()
		ln.Close()
		got.mu.Lock()
		list := append([]accesslog.Entry(nil), got.list...)
		got.mu.Unlock()
		data, _ := json.Marshal(list)
		if strings.Contains(string(data), m) {
			t.Errorf("%s: the log holds the marker: %s", c.target, data)
		}
		switch {
		case c.want == "" && len(list) != 0:
			t.Errorf("%s (%q): logged %+v, want nothing", c.target, strings.TrimSpace(status), list)
		case c.want != "" && (len(list) == 0 || list[0].Target != c.want || list[0].URL != ""):
			t.Errorf("%s (%q): logged %+v, want the target %s", c.target, strings.TrimSpace(status), list, c.want)
		}
	}
}
