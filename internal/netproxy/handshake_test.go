package netproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/echtest"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// upstream is every host the proxy dials in these tests. It answers a line of
// TLS with "tls: " and the line, and a line of anything else with "plain: "
// and the line. It counts the bytes that reach it.
type upstream struct {
	addr   string
	bytes  atomic.Int64
	banner string // sent first, when set, as by a server that speaks first
}

func newUpstream(t *testing.T, banner string) *upstream {
	t.Helper()
	certs := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(certs.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	u := &upstream{addr: ln.Addr().String(), banner: banner}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go u.serve(c, certs.TLS.Certificates)
		}
	}()
	return u
}

func (u *upstream) serve(c net.Conn, certs []tls.Certificate) {
	defer c.Close()
	if u.banner != "" {
		io.WriteString(c, u.banner)
	}
	br := bufio.NewReader(countReads{c, &u.bytes})
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] != recordHandshake {
		line, _ := br.ReadString('\n')
		io.WriteString(c, "plain: "+line)
		return
	}
	tc := tls.Server(readerConn{c, br}, &tls.Config{Certificates: certs, EncryptedClientHelloKeys: echtest.ServerKeys("site.example", "front.example")})
	line, _ := bufio.NewReader(tc).ReadString('\n')
	io.WriteString(tc, "tls: "+line)
}

type countReads struct {
	net.Conn
	n *atomic.Int64
}

func (c countReads) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.n.Add(int64(n))
	return n, err
}

// readerConn reads through a buffer that already holds some of what came.
type readerConn struct {
	net.Conn
	r io.Reader
}

func (c readerConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// handshakeProxy starts a proxy whose every name resolves to a public address
// and whose every connection reaches up.
func handshakeProxy(t *testing.T, up *upstream, cfg Config) (*Proxy, *entries) {
	t.Helper()
	got := &entries{}
	cfg.Log = got.add
	cfg.helloWait = 300 * time.Millisecond
	cfg.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
	}
	cfg.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, up.addr)
	}
	p, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p, got
}

// open sends a CONNECT line and returns the connection after a 200, or the
// proxy's answer.
func open(t *testing.T, p *Proxy, authority string) (net.Conn, string) {
	t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	// The Host header holds no user information, which Go's server refuses
	// there.
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority[strings.LastIndex(authority, "@")+1:])
	br := bufio.NewReader(c)
	status, _ := br.ReadString('\n')
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	if !strings.HasPrefix(status, "HTTP/1.1 200") {
		return nil, strings.TrimSpace(status)
	}
	return readerConn{c, br}, ""
}

// client is what the program in the tunnel does; it returns what it read, or
// its error.
type client func(c net.Conn) string

func speakTLS(name string, protos ...string) client {
	return func(c net.Conn) string {
		tc := tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: protos})
		tc.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(tc, "hello\n"); err != nil {
			return err.Error()
		}
		line, err := bufio.NewReader(tc).ReadString('\n')
		if err != nil {
			return err.Error()
		}
		return strings.TrimSpace(line)
	}
}

func speakPlain(c net.Conn) string {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "hello\n")
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "closed"
	}
	return strings.TrimSpace(line)
}

// listenFirst reads the server's first line before it says anything.
func listenFirst(c net.Conn) string {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	banner, err := br.ReadString('\n')
	if err != nil {
		return "no banner"
	}
	io.WriteString(c, "hello\n")
	line, err := br.ReadString('\n')
	if err != nil {
		return strings.TrimSpace(banner) + ", then closed"
	}
	return strings.TrimSpace(banner) + ", then " + strings.TrimSpace(line)
}

func silent(c net.Conn) string {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		return err.Error()
	}
	return "closed"
}

func partial(c net.Conn) string {
	c.Write(hello(sni("site.example"))[:20])
	return silent(c)
}

func hangUp(c net.Conn) string {
	c.Close()
	return "hung up"
}

func partialReset(c net.Conn) string {
	c.Write(hello(sni("site.example"))[:20])
	time.Sleep(50 * time.Millisecond) // so that the bytes arrive first
	return reset(c)
}

// reset closes the connection with a reset, as a client that gives up does.
func reset(c net.Conn) string {
	c.(readerConn).Conn.(*net.TCPConn).SetLinger(0)
	c.Close()
	return "reset"
}

// handshakeOf returns the proxy's refusal of a handshake in the log, if any.
func handshakeOf(t *testing.T, got *entries, p *Proxy) *accesslog.Entry {
	t.Helper()
	// The tunnel's last line comes after its refusal, if any.
	for deadline := time.Now().Add(5 * time.Second); p.Running() > 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	got.mu.Lock()
	defer got.mu.Unlock()
	for i, e := range got.list {
		if e.Op == event.OpProxyHandshake {
			return &got.list[i]
		}
	}
	return nil
}

// A tunnel to port 443 of a host name carries a TLS handshake that names that
// host, or nothing at all; other ports, and hosts of network.not_tls, carry
// anything but a handshake that names another host. Nothing of a refused
// handshake reaches the host, and the host's own first words are not held.
func TestTunnelChecksTheHandshake(t *testing.T) {
	big := append(manyProtocols(), "http/1.1")
	for _, c := range []struct {
		name, target, banner string
		notTLS               []string
		client               client
		want                 string // what the client read
		reason, named        string // the refusal in the log
	}{
		{"the host's name", "site.example:443", "", nil, speakTLS("site.example"), "tls: hello", "", ""},
		{"the host's name in other case, with a dot", "site.example:443", "", nil, speakTLS("Site.Example."), "tls: hello", "", ""},
		{"a hello of more than one record", "site.example:443", "", nil, speakTLS("site.example", big...), "tls: hello", "", ""},
		{"another host's name", "site.example:443", "", nil, speakTLS("other.example"), "remote error: tls: access denied", OtherName, "other.example"},
		{"a name that starts with the host's", "site.example:443", "", nil, speakTLS("site.example.other.example"), "remote error: tls: access denied", OtherName, "site.example.other.example"},
		{"no name", "site.example:443", "", nil, speakTLS(""), "remote error: tls: access denied", NoName, ""},
		{"plain bytes", "site.example:443", "", nil, speakPlain, "closed", NotTLS, ""},
		{"nothing, for too long", "site.example:443", "", nil, silent, "closed", HelloTooSlow, ""},
		{"a hello that stops", "site.example:443", "", nil, partial, "closed", HelloTooSlow, ""},
		{"a server that speaks first", "site.example:443", "SSH-2.0-up\r\n", nil, listenFirst, "SSH-2.0-up, then closed", NotTLS, ""},
		{"a client that hangs up", "site.example:443", "", nil, hangUp, "hung up", "", ""},
		{"a client that resets", "site.example:443", "", nil, reset, "reset", "", ""},
		{"a client that resets on another port", "site.example:8443", "", nil, reset, "reset", "", ""},
		{"a hello cut off by a reset", "site.example:443", "", nil, partialReset, "reset", BadHello, ""},

		{"plain bytes to a host of not_tls", "plain.example:443", "", []string{"plain.example"}, speakPlain, "plain: hello", "", ""},
		{"a server of not_tls that speaks first", "plain.example:443", "SSH-2.0-up\r\n", []string{"plain.example"}, listenFirst, "SSH-2.0-up, then plain: hello", "", ""},
		{"another name to a host of not_tls", "plain.example:443", "", []string{"plain.example"}, speakTLS("other.example"), "remote error: tls: access denied", OtherName, "other.example"},
		{"no name to a host of not_tls", "plain.example:443", "", []string{"plain.example"}, speakTLS(""), "tls: hello", "", ""},
		{"not_tls covers only its host", "site.example:443", "", []string{"plain.example"}, speakPlain, "closed", NotTLS, ""},

		{"plain bytes to another port", "site.example:8443", "", nil, speakPlain, "plain: hello", "", ""},
		{"the host's name on another port", "site.example:8443", "", nil, speakTLS("site.example"), "tls: hello", "", ""},
		{"another name on another port", "site.example:8443", "", nil, speakTLS("other.example"), "remote error: tls: access denied", OtherName, "other.example"},
		{"nothing to another port", "site.example:8443", "", nil, silent, "i/o timeout", "", ""},

		{"an address the policy lists", "203.0.113.7:443", "", nil, speakTLS("other.example"), "tls: hello", "", ""},
		{"plain bytes to an address", "203.0.113.7:443", "", nil, speakPlain, "plain: hello", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t, c.banner)
			p, got := handshakeProxy(t, up, Config{NotTLS: func(h string) bool { return slices.Contains(c.notTLS, h) }})
			conn, refused := open(t, p, c.target)
			if refused != "" {
				t.Fatalf("CONNECT answered %q", refused)
			}
			read := c.client(conn)
			if !strings.Contains(read, c.want) {
				t.Errorf("the client read %q, want %q", read, c.want)
			}
			conn.Close()
			e := handshakeOf(t, got, p)
			switch {
			case c.reason == "" && e != nil:
				t.Errorf("refused: %+v", e)
			case c.reason != "" && e == nil:
				t.Errorf("not refused, want %q", c.reason)
			case e != nil:
				if e.Handshake != c.reason || e.ServerName != c.named || e.Verdict != event.Deny || e.Kind != string(event.NetConnect) || e.Target != c.target || e.Conn != 1 {
					t.Errorf("the refusal: %+v", e)
				}
				if n := up.bytes.Load(); n != 0 {
					t.Errorf("%d bytes of a refused tunnel reached the host", n)
				}
				want := event.Record{RawOp: event.OpProxyHandshake, Arg: c.target, Verdict: event.Deny, Proc: "proxy", Count: 1}
				if !slices.Contains(p.Records(), want) {
					t.Errorf("records: %+v", p.Records())
				}
			}
			var kept []Refusal
			if c.reason != "" {
				kept = []Refusal{{c.target, c.reason, c.named}}
			}
			if !slices.Equal(p.Refused(), kept) {
				t.Errorf("Refused: %+v, want %+v", p.Refused(), kept)
			}
		})
	}
}

// What a handshake named is kept as it came, cut to the log's limit, and
// shown escaped.
func TestHandshakeNameInTheLog(t *testing.T) {
	up := newUpstream(t, "")
	p, got := handshakeProxy(t, up, Config{})
	conn, _ := open(t, p, "site.example:443")
	long := "a\x00b\nc" + strings.Repeat("x", 300)
	conn.Write(hello(sni(long)))
	silent(conn)
	e := handshakeOf(t, got, p)
	if e == nil || e.ServerName != long {
		t.Fatalf("the refusal: %+v", e)
	}
	path := t.TempDir() + "/" + accesslog.FileName
	w, err := accesslog.Create(path, accesslog.Header{})
	if err != nil {
		t.Fatal(err)
	}
	w.Add(*e)
	w.Close(accesslog.Footer{})
	data, _ := os.ReadFile(path)
	if text := string(data); strings.Contains(text, "\x00") || strings.Contains(text, "b\nc") || !strings.Contains(text, `"server_name":"a\u0000b\nc`) || !strings.Contains(text, `"server_name":305`) {
		t.Errorf("the entry as written: %s", text)
	}
	if text := e.Text(event.Homes{}); !strings.Contains(text, `handshake: the server name is another host, naming "a\x00b\nc`) {
		t.Errorf("the entry as shown: %s", text)
	}
}

// The published ways around a proxy's allowlist: a zero byte in the host, a
// suffix or a prefix of an allowed name, a trailing dot, mixed case, encoded
// dots, numeric and octal addresses, IPv6 forms, user information, and an
// empty allowlist. Each is refused, or compared exactly with the allowed name
// and then with the name in the handshake.
func TestPublishedBypasses(t *testing.T) {
	allowing := func(t *testing.T, hosts ...string) func(string) bool {
		doc := &policy.Document{}
		for _, h := range hosts {
			doc.NetAllow = append(doc.NetAllow, policy.Text{Value: h})
		}
		dir := t.TempDir()
		p, err := policy.Resolver{Dirs: policy.Dirs{Home: dir + "/home", RealHome: dir + "/home", Workspace: dir + "/ws", Tmp: dir + "/tmp"}}.Resolve(doc)
		if err != nil {
			t.Fatal(err)
		}
		return func(target string) bool { return policy.Decide(p, event.ProxyEvent(target, nil)).Allow }
	}
	for _, c := range []struct {
		name, authority string
		allow           []string
		client          client
		want            string // the start of the proxy's refusal of CONNECT, or what the client read
	}{
		{"a zero byte in the host", "site.example\x00.other.example:443", []string{"site.example"}, nil, "HTTP/1.1 400"},
		{"an escaped zero byte", "site.example%00.other.example:443", []string{"site.example"}, nil, "HTTP/1.1 400"},
		{"a zero byte in the handshake", "site.example:443", []string{"site.example"}, speakTLS("site.example\x00.other.example"), "access denied"},
		{"the allowed name as a prefix", "site.example.other.example:443", []string{"site.example"}, nil, "HTTP/1.1 403"},
		{"the allowed name as a suffix", "othersite.example:443", []string{"site.example"}, nil, "HTTP/1.1 403"},
		{"a subdomain of the allowed name", "a.site.example:443", []string{"site.example"}, nil, "HTTP/1.1 403"},
		{"a trailing dot", "site.example.:443", []string{"site.example"}, speakTLS("site.example."), "tls: hello"},
		{"two trailing dots", "site.example..:443", []string{"site.example"}, nil, "HTTP/1.1 400"},
		{"an empty label", "site..example:443", []string{"site.example"}, nil, "HTTP/1.1 400"},
		{"mixed case", "SITE.example:443", []string{"site.example"}, speakTLS("Site.Example"), "tls: hello"},
		{"mixed case, then another host", "SITE.example:443", []string{"site.example"}, speakTLS("other.example"), "access denied"},
		{"encoded dots", "site%2eexample:443", []string{"site.example"}, nil, "HTTP/1.1 400"},
		{"an ideographic full stop", "site\u3002example:443", []string{"site.example"}, nil, "HTTP/1.1 400"},
		{"a decimal address", "3405803777:443", []string{"203.0.113.1"}, nil, "HTTP/1.1 403"},
		{"an octal address", "0313.0.0161.01:443", []string{"203.0.113.1"}, nil, "HTTP/1.1 403"},
		{"a hexadecimal address", "0xcb.0.0x71.1:443", []string{"203.0.113.1"}, nil, "HTTP/1.1 403"},
		{"a short address", "203.113.1:443", []string{"203.0.113.1"}, nil, "HTTP/1.1 403"},
		{"an IPv4-mapped IPv6 address", "[::ffff:203.0.113.1]:443", []string{"site.example"}, nil, "HTTP/1.1 403"},
		{"a loopback IPv6 address", "[::1]:443", []string{"site.example"}, nil, "HTTP/1.1 403"},
		{"an IPv6 address with a zone", "[fe80::1%25en0]:443", []string{"site.example"}, nil, "HTTP/1.1 403"},
		{"an allowed IPv6 address, written long", "[2001:0db8:0000:0000:0000:0000:0000:0001]:443", []string{"[2001:db8::1]"}, speakTLS("other.example"), "tls: hello"},
		{"user information naming another host", "other.example@site.example:443", []string{"site.example"}, speakTLS("other.example"), "access denied"},
		{"user information, then the host's name", "other.example@site.example:443", []string{"site.example"}, speakTLS("site.example"), "tls: hello"},
		{"user information as the allowed name", "site.example@other.example:443", []string{"site.example"}, nil, "HTTP/1.1 403"},
		{"another host in the handshake", "site.example:443", []string{"site.example"}, speakTLS("other.example"), "access denied"},
		{"another allowed host in the handshake", "a.cdn.example:443", []string{"*.cdn.example"}, speakTLS("b.cdn.example"), "access denied"},
		{"an empty allowlist", "site.example:443", nil, nil, "HTTP/1.1 403"},
	} {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t, "")
			p, _ := handshakeProxy(t, up, Config{Allow: allowing(t, c.allow...)})
			conn, answer := open(t, p, c.authority)
			if c.client == nil {
				if !strings.HasPrefix(answer, c.want) {
					t.Errorf("CONNECT answered %q, want %q", answer, c.want)
				}
				return
			}
			if answer != "" {
				t.Fatalf("CONNECT answered %q", answer)
			}
			if read := c.client(conn); !strings.Contains(read, c.want) {
				t.Errorf("the client read %q, want %q", read, c.want)
			}
		})
	}
}

// The proxy keeps each refused tunnel once, so a client that retries does not
// push the others out, and keeps no more than maxRefused of them.
func TestRefusedIsBounded(t *testing.T) {
	p := &Proxy{}
	for range 2 * maxRefused {
		p.refuse(Refusal{"a.example:443", EncryptedSNI, ""})
	}
	p.refuse(Refusal{"b.example:443", OtherName, "c.example"})
	if got := p.Refused(); len(got) != 2 || got[1].Name != "c.example" {
		t.Errorf("retries: %+v", got)
	}
	for i := range 2 * maxRefused {
		p.refuse(Refusal{fmt.Sprintf("h%d.example:443", i), NoName, ""})
	}
	if n := len(p.Refused()); n != maxRefused {
		t.Errorf("%d kept", n)
	}
}

// speakECH sends an encrypted client hello, whose outer name is public and
// whose inner name, which the proxy cannot read, is inner.
func speakECH(public, inner string) client {
	return func(c net.Conn) string {
		tc := tls.Client(c, &tls.Config{ServerName: inner, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: echtest.ConfigList(public)})
		tc.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(tc, "hello\n"); err != nil {
			return err.Error()
		}
		if !tc.ConnectionState().ECHAccepted {
			return "the host did not take the encrypted hello"
		}
		line, err := bufio.NewReader(tc).ReadString('\n')
		if err != nil {
			return err.Error()
		}
		return strings.TrimSpace(line)
	}
}

// sendRaw writes bytes and says whether the proxy answered them with its
// refusal; otherwise they went on to the host, which hangs up on them.
func sendRaw(raw []byte) client {
	return func(c net.Conn) string {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write(raw); err != nil {
			return err.Error()
		}
		got, _ := io.ReadAll(c)
		if bytes.Equal(got, accessDenied) {
			return "refused"
		}
		return "went on"
	}
}

// findingOf returns what the handshake check found in the log, if anything.
func findingOf(t *testing.T, got *entries, p *Proxy) *accesslog.Entry {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); p.Running() > 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	got.mu.Lock()
	defer got.mu.Unlock()
	for i, e := range got.list {
		if e.Handshake != "" {
			return &got.list[i]
		}
	}
	return nil
}

// An encrypted client hello is refused, unless network.encrypted_hello lists
// the host and port of the tunnel and the outer name is still the host; what
// the inner hello names is not seen. Observe mode lets every handshake
// through, and logs what the check found as allowed.
func TestTunnelAndEncryptedHello(t *testing.T) {
	for _, c := range []struct {
		name, target string
		listed       []string // network.encrypted_hello
		observe      bool
		client       client
		want         string // what the client read
		op, reason   string // what the log and the trace have
		named        string
		verdict      event.Verdict
	}{
		{"an encrypted hello", "site.example:443", nil, false, speakECH("site.example", "site.example"), "remote error: tls: access denied", event.OpProxyEncryptedHello, EncryptedSNI, "site.example", event.Deny},
		{"an encrypted hello to a listed host", "site.example:443", []string{"site.example:443"}, false, speakECH("site.example", "site.example"), "tls: hello", event.OpProxyEncryptedHello, EncryptedSNI, "site.example", event.Allow},
		{"the inner name is not seen", "site.example:443", []string{"site.example:443"}, false, speakECH("site.example", "other.example"), "tls: hello", event.OpProxyEncryptedHello, EncryptedSNI, "site.example", event.Allow},
		{"another outer name to a listed host", "site.example:443", []string{"site.example:443"}, false, speakECH("front.example", "site.example"), "remote error: tls: access denied", event.OpProxyHandshake, OtherName, "front.example", event.Deny},
		{"a listed host, on another port", "site.example:8443", []string{"site.example:443"}, false, speakECH("site.example", "site.example"), "remote error: tls: access denied", event.OpProxyEncryptedHello, EncryptedSNI, "site.example", event.Deny},
		{"a listed port", "site.example:8443", []string{"site.example:8443"}, false, speakECH("site.example", "site.example"), "tls: hello", event.OpProxyEncryptedHello, EncryptedSNI, "site.example", event.Allow},
		{"another host than the listed one", "other.example:443", []string{"site.example:443"}, false, speakECH("other.example", "other.example"), "remote error: tls: access denied", event.OpProxyEncryptedHello, EncryptedSNI, "other.example", event.Deny},
		{"a plain hello of another name to a listed host", "site.example:443", []string{"site.example:443"}, false, speakTLS("other.example"), "remote error: tls: access denied", event.OpProxyHandshake, OtherName, "other.example", event.Deny},
		{"a plain hello to a listed host", "site.example:443", []string{"site.example:443"}, false, speakTLS("site.example"), "tls: hello", "", "", "", ""},
		{"an encrypted hello with no outer name to a listed host", "site.example:443", []string{"site.example:443"}, false, sendRaw(hello(ext(extEncryptedHello, []byte{0}))), "refused", event.OpProxyHandshake, NoName, "", event.Deny},
		{"the same on another port, where no name is needed", "site.example:8443", []string{"site.example:8443"}, false, sendRaw(hello(ext(extEncryptedHello, []byte{0}))), "went on", event.OpProxyEncryptedHello, EncryptedSNI, "", event.Allow},

		{"observe: an encrypted hello", "site.example:443", nil, true, speakECH("site.example", "site.example"), "tls: hello", event.OpProxyEncryptedHello, EncryptedSNI, "site.example", event.Allow},
		{"observe: another name", "site.example:443", nil, true, speakTLS("other.example"), "tls: hello", event.OpProxyHandshakeSeen, OtherName, "other.example", event.Allow},
		{"observe: a hello that stops", "site.example:443", nil, true, partial, "i/o timeout", event.OpProxyHandshakeSeen, HelloTooSlow, "", event.Allow},
		{"observe: plain bytes", "site.example:443", nil, true, speakPlain, "plain: hello", "", "", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t, "")
			cfg := Config{EncryptedHello: func(target string) bool { return slices.Contains(c.listed, target) }, Observe: c.observe}
			if c.observe {
				cfg.NotTLS = anyHost // as observe mode has it
			}
			p, got := handshakeProxy(t, up, cfg)
			conn, refused := open(t, p, c.target)
			if refused != "" {
				t.Fatalf("CONNECT answered %q", refused)
			}
			if read := c.client(conn); !strings.Contains(read, c.want) {
				t.Errorf("the client read %q, want %q", read, c.want)
			}
			conn.Close()
			e := findingOf(t, got, p)
			switch {
			case c.op == "" && e != nil:
				t.Errorf("found: %+v", e)
			case c.op != "" && e == nil:
				t.Errorf("nothing found, want %s", c.op)
			case e != nil:
				if e.Op != c.op || e.Handshake != c.reason || e.ServerName != c.named || e.Verdict != c.verdict || e.Target != c.target || e.Conn != 1 {
					t.Errorf("the finding: %+v", e)
				}
				want := event.Record{RawOp: c.op, Arg: c.target, Verdict: c.verdict, Proc: "proxy", Count: 1}
				if !slices.Contains(p.Records(), want) {
					t.Errorf("records: %+v", p.Records())
				}
			}
			if reached := up.bytes.Load() > 0; reached != (c.verdict != event.Deny) {
				t.Errorf("%d bytes reached the host", up.bytes.Load())
			}
			var kept []Refusal
			if c.verdict == event.Deny {
				kept = []Refusal{{c.target, c.reason, c.named}}
			}
			if !slices.Equal(p.Refused(), kept) {
				t.Errorf("Refused: %+v, want %+v", p.Refused(), kept)
			}
		})
	}
}
