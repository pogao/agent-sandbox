// Package netproxy is the local HTTP and CONNECT proxy that all non-loopback
// traffic of a run goes through. It records every host and refuses the ones the
// policy does not allow. Of TLS it reads only the client's first message, for
// the host it names (hello.go).
package netproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/event"
)

// Config says what the proxy lets through.
type Config struct {
	// Allow decides one "host:port". Nil allows every host.
	Allow func(target string) bool
	// AllowLiteral reports whether a target may resolve to a private address:
	// true only when the policy lists the address itself.
	AllowLiteral func(target string) bool
	// NotTLS reports the host names whose port 443 may carry something other
	// than TLS (network.not_tls). A tunnel to port 443 of any other name must
	// begin with a TLS handshake that names the host. On other ports, and for
	// these names, a handshake is checked only if the client begins with one.
	// Nil means none.
	NotTLS func(host string) bool
	// EncryptedHello reports the "host:port" targets that may get an
	// encrypted client hello (network.encrypted_hello), whose outer server
	// name must still be the host. Nil means none.
	EncryptedHello func(target string) bool
	// Observe lets every tunnel through, whatever its handshake, and reports
	// what the check found instead: observe mode reaches every public host
	// anyway, so a refusal would protect nothing.
	Observe bool
	// Log, if set, receives an entry for every request with its decision, and
	// then what came of what was let through. It must not block.
	Log func(accesslog.Entry)

	// resolve, dial, closeWait, and helloWait are replaced in tests.
	resolve   func(ctx context.Context, host string) ([]netip.Addr, error)
	dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	closeWait time.Duration
	helloWait time.Duration
}

// closeWait is how long Close waits for the requests it ended to finish, so
// that each logs what went through it.
const closeWait = 2 * time.Second

// Proxy listens on loopback until closed.
type Proxy struct {
	cfg    Config
	ln     net.Listener
	server *http.Server

	mu      sync.Mutex
	index   map[event.Record]int
	records []event.Record
	paid    []string
	refused []Refusal // tunnels that the handshake check refused
	tunnels map[net.Conn]struct{}
	conns   atomic.Int64 // requests received, to number them in the log
	// handlers counts the requests being handled. Once closing is set, none
	// is added.
	handlers sync.WaitGroup
	running  int
	closing  bool
}

// Start listens on a random loopback port.
func Start(cfg Config) (*Proxy, error) {
	if cfg.resolve == nil {
		cfg.resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if cfg.dial == nil {
		cfg.dial = (&net.Dialer{Timeout: 20 * time.Second}).DialContext
	}
	if cfg.closeWait == 0 {
		cfg.closeWait = closeWait
	}
	if cfg.helloWait == 0 {
		cfg.helloWait = helloWait
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{cfg: cfg, ln: ln, index: map[event.Record]int{}, tunnels: map[net.Conn]struct{}{}}
	p.server = &http.Server{Handler: http.HandlerFunc(p.serve), ReadHeaderTimeout: 30 * time.Second}
	go p.server.Serve(ln)
	return p, nil
}

// Port is the loopback port clients connect to.
func (p *Proxy) Port() int { return p.ln.Addr().(*net.TCPAddr).Port }

// Close stops the proxy and every open tunnel and request, and waits a while
// for their handlers to log what went through them.
func (p *Proxy) Close() error {
	err := p.server.Close()
	p.mu.Lock()
	p.closing = true
	for c := range p.tunnels {
		c.Close()
	}
	p.mu.Unlock()
	done := make(chan struct{})
	go func() {
		p.handlers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(p.cfg.closeWait):
	}
	return err
}

// Running counts the requests still being handled. After Close, their last
// line comes too late for the log.
func (p *Proxy) Running() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running
}

// begin counts a request being handled, unless the proxy is closing.
func (p *Proxy) begin() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		return false
	}
	p.handlers.Add(1)
	p.running++
	return true
}

func (p *Proxy) end() {
	p.mu.Lock()
	p.running--
	p.mu.Unlock()
	p.handlers.Done()
}

// Records returns the distinct connections seen, in first-seen order.
func (p *Proxy) Records() []event.Record {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]event.Record(nil), p.records...)
}

// Paid lists attempts to reach a paid model provider. Any entry means the run
// broke the rule in PLAN.md §12.1.
func (p *Proxy) Paid() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.paid...)
}

// Refusal is a tunnel that the handshake check refused: its target, why, and
// the server name that the client sent, if any.
type Refusal struct{ Target, Reason, Name string }

// Refused returns the tunnels that the handshake check refused, in order.
func (p *Proxy) Refused() []Refusal {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Refusal(nil), p.refused...)
}

// refuse keeps a refusal of the handshake check, each once, and no more than
// maxRefused of them.
func (p *Proxy) refuse(r Refusal) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.refused) < maxRefused && !slices.Contains(p.refused, r) {
		p.refused = append(p.refused, r)
	}
}

const maxRefused = 100

func (p *Proxy) record(op, target string, verdict event.Verdict) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := event.Record{RawOp: op, Arg: target, Verdict: verdict, Proc: "proxy"}
	i, ok := p.index[key]
	if !ok {
		i = len(p.records)
		p.index[key] = i
		p.records = append(p.records, key)
	}
	p.records[i].Count++
	if op == event.OpProxyPaid {
		p.paid = append(p.paid, target)
	}
}

// log stamps an entry and hands it on.
func (p *Proxy) log(e accesslog.Entry) {
	if p.cfg.Log != nil {
		e.T, e.Src = time.Now(), accesslog.Proxy
		p.cfg.Log(e)
	}
}

func (p *Proxy) serve(w http.ResponseWriter, r *http.Request) {
	if !p.begin() {
		http.Error(w, "asbx proxy: closing", http.StatusServiceUnavailable)
		return
	}
	defer p.end()
	start := time.Now()
	target, err := requestTarget(r)
	if err != nil {
		http.Error(w, "asbx proxy: "+err.Error(), http.StatusBadRequest)
		return
	}
	conn := p.conns.Add(1)
	addr, op, verdict, refusal := p.admit(r.Context(), target)
	p.record(op, target, verdict)
	since := func() int64 { return time.Since(start).Milliseconds() }
	if r.Method == http.MethodConnect {
		p.log(accesslog.Entry{Kind: string(event.NetConnect), Target: target, Verdict: verdict, Op: op, Conn: conn})
		status, sent, received := http.StatusOK, int64(0), int64(0)
		if refusal != nil {
			status = refuse(w, refusal)
		} else {
			status, sent, received = p.tunnel(w, r, addr, target, conn)
		}
		if verdict == event.Allow {
			p.log(accesslog.Entry{Kind: accesslog.KindClose, Target: target, Conn: conn, Status: status, Sent: sent, Received: received, MS: since()})
		}
		return
	}
	e := requestEntry(r, target)
	e.Verdict, e.Op, e.Conn = verdict, op, conn
	if refusal != nil {
		e.Status = refuse(w, refusal)
	} else {
		e.Status, e.Sent, e.Received = p.forward(w, r, addr)
	}
	e.MS = since()
	p.log(e)
}

// requestEntry describes a plain http request without what may hold a
// secret: the user information and the query of its URL. Only the length of
// the query is kept. The path is the one sent, with its escapes, so that
// "/a%2Fb" is not logged as "/a/b". A client does not send a fragment; the
// server reads one that is sent as part of the path, or of the query when it
// comes after the "?", so the path is cut at a "#" as well.
func requestEntry(r *http.Request, target string) accesslog.Entry {
	return accesslog.Entry{Kind: accesslog.KindHTTP, Target: target, Method: r.Method, URL: "http://" + target + sentPath(r.RequestURI), QueryBytes: len(r.URL.RawQuery)}
}

// sentPath returns the path of an absolute request target as it was sent.
// The authority ends at the first "/", "?", or "#"; there is a path only if
// that is a "/", and it ends at the next "?" or "#". Go's reader takes the
// query first, so a slash in the query never starts a path.
func sentPath(uri string) string {
	_, rest, ok := strings.Cut(uri, "://")
	if !ok {
		return ""
	}
	i := strings.IndexAny(rest, "/?#")
	if i < 0 || rest[i] != '/' {
		return ""
	}
	rest = rest[i:]
	if j := strings.IndexAny(rest, "?#"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// requestTarget returns the canonical "host:port" a request asks for.
func requestTarget(r *http.Request) (string, error) {
	hostport, defaultPort := r.Host, "443"
	if r.Method != http.MethodConnect {
		if r.URL.Scheme != "http" || r.URL.Host == "" {
			return "", errors.New("send an absolute http:// URL, or CONNECT for https")
		}
		hostport, defaultPort = r.URL.Host, "80"
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = strings.Trim(hostport, "[]"), defaultPort
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("bad port %q", port)
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return "", errors.New("missing host")
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", fmt.Errorf("bad host %q: a name has no empty label", host)
	}
	return net.JoinHostPort(host, port), nil
}

// refusalError explains a refused connection to the client.
type refusalError struct {
	status int
	msg    string
}

func (e *refusalError) Error() string { return e.msg }

// refuse answers with the status of the refusal, which it returns.
func refuse(w http.ResponseWriter, err error) int {
	status := http.StatusForbidden
	var re *refusalError
	if errors.As(err, &re) {
		status = re.status
	}
	w.Header().Set("X-Asbx", "refused")
	http.Error(w, "asbx: "+err.Error(), status)
	return status
}

// admit applies the cost guard, the policy, and the private-address check, and
// returns the vetted address to dial, and the operation and verdict to record.
// Dialing that address, not the name, means a second lookup cannot give a
// different answer.
func (p *Proxy) admit(ctx context.Context, target string) (addr, op string, verdict event.Verdict, err error) {
	host, port, _ := net.SplitHostPort(target)
	refused := func(op string, status int, format string, args ...any) (string, string, event.Verdict, error) {
		return "", op, event.Deny, &refusalError{status, fmt.Sprintf(format, args...)}
	}
	if IsPaidHost(host) {
		return refused(event.OpProxyPaid, http.StatusForbidden, "%s belongs to a paid model provider, and this build never allows those", host)
	}
	if p.cfg.Allow != nil && !p.cfg.Allow(target) {
		return refused(event.OpProxyConnect, http.StatusForbidden, "%s is not allowed by the sandbox policy (network.allow)", target)
	}
	addrs := []netip.Addr{}
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, a)
	} else {
		if addrs, err = p.cfg.resolve(ctx, host); err != nil || len(addrs) == 0 {
			return "", event.OpProxyConnect, event.Allow, &refusalError{http.StatusBadGateway, "cannot resolve " + host}
		}
	}
	for _, a := range addrs {
		if local(a) && (p.cfg.AllowLiteral == nil || !p.cfg.AllowLiteral(target)) {
			if _, err := netip.ParseAddr(host); err != nil {
				return refused(event.OpProxyLocal, http.StatusForbidden, "%s leads to this machine or the local network", host)
			}
			return refused(event.OpProxyConnect, http.StatusForbidden, "%s is an address on this machine or the local network", host)
		}
	}
	return net.JoinHostPort(addrs[0].Unmap().String(), port), event.OpProxyConnect, event.Allow, nil
}

// IsLocal reports addresses of this machine and of the networks around it,
// which the proxy refuses for a name.
func IsLocal(a netip.Addr) bool { return local(a) }

// local reports addresses of this machine and of the networks around it.
func local(a netip.Addr) bool {
	a = a.Unmap()
	if nat64.Contains(a) {
		v6 := a.As16()
		a = netip.AddrFrom4([4]byte(v6[12:]))
	}
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified() ||
		a.IsMulticast() || a.IsInterfaceLocalMulticast() || cgnat.Contains(a) || attached(a, interfaces())
}

var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
	nat64 = netip.MustParsePrefix("64:ff9b::/96") // an IPv4 address follows
)

func interfaces() []net.Addr {
	nets, _ := net.InterfaceAddrs()
	return nets
}

// attached reports addresses on the networks of the given interfaces. With IPv6
// these are often public ones.
func attached(a netip.Addr, nets []net.Addr) bool {
	return slices.ContainsFunc(nets, func(n net.Addr) bool {
		p, err := netip.ParsePrefix(n.String())
		return err == nil && p.Contains(a)
	})
}

// tunnel connects the client to addr and returns the status it answered with,
// and the bytes sent to and received from addr; found records what the
// handshake check finds. The host's bytes go to the client at once; the
// client's wait until its handshake has been read, so that a protocol where
// the server speaks first still works.
func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request, addr, target string, conn int64) (status int, sent, received int64) {
	up, err := p.cfg.dial(r.Context(), "tcp", addr)
	if err != nil {
		return refuse(w, &refusalError{http.StatusBadGateway, "cannot connect: " + err.Error()}), 0, 0
	}
	defer up.Close()
	client, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return http.StatusInternalServerError, 0, 0
	}
	defer client.Close()
	if !p.track(client, up) {
		return http.StatusOK, 0, 0 // the proxy closed while it dialed
	}
	defer p.untrack(client, up)
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return http.StatusOK, 0, 0
	}
	done := make(chan struct{}, 2)
	pipe := func(dst net.Conn, src io.Reader, n *int64) {
		*n, _ = io.Copy(dst, src)
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(client, up, &received)
	// buf holds anything the client sent early.
	hello, bad := p.checkHello(client, buf.Reader, target)
	if bad != nil {
		p.found(target, conn, bad)
	}
	if bad != nil && !bad.passed {
		if bad.reason != NotTLS {
			client.Write(accessDenied) // the client spoke TLS, and will say why
		}
		client.Close()
		up.Close()
		<-done
		return http.StatusOK, 0, received
	}
	if _, err := up.Write(hello); err != nil {
		client.Close()
		<-done
		return http.StatusOK, 0, received
	}
	go pipe(up, buf, &sent)
	<-done
	<-done
	return http.StatusOK, sent + int64(len(hello)), received
}

// found records and logs what the handshake check found in a tunnel: a
// refusal, or a finding that was let through.
func (p *Proxy) found(target string, conn int64, bad *handshakeError) {
	op, verdict := event.OpProxyHandshake, event.Deny
	switch {
	case bad.reason == EncryptedSNI:
		op = event.OpProxyEncryptedHello
	case bad.passed:
		op = event.OpProxyHandshakeSeen
	}
	if bad.passed {
		verdict = event.Allow
	} else {
		p.refuse(Refusal{target, bad.reason, bad.name})
	}
	p.record(op, target, verdict)
	p.log(accesslog.Entry{Kind: string(event.NetConnect), Target: target, Verdict: verdict, Op: op, Conn: conn, Handshake: bad.reason, ServerName: bad.name})
}

// accessDenied is a TLS alert record: fatal, access_denied (RFC 8446, 6.2).
var accessDenied = []byte{21, 3, 3, 0, 2, 2, 49}

// checkHello reads the client's ClientHello, if the tunnel needs one or the
// client begins with one, and returns the bytes it read, which go on to the
// host, and what the check found, which refuses the tunnel unless it passed. A
// tunnel to an address that the policy lists itself has no name to compare.
func (p *Proxy) checkHello(client net.Conn, br *bufio.Reader, target string) ([]byte, *handshakeError) {
	host, port, _ := net.SplitHostPort(target)
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, nil
	}
	required := port == "443" && (p.cfg.NotTLS == nil || !p.cfg.NotTLS(host))
	if !required {
		// Wait as long as it takes: where the server speaks first, the client
		// sends nothing before it.
		if b, err := br.Peek(1); err != nil || b[0] != recordHandshake {
			return nil, nil
		}
	}
	client.SetReadDeadline(time.Now().Add(p.cfg.helloWait))
	defer client.SetReadDeadline(time.Time{})
	raw, name, err := readHello(br)
	var bad *handshakeError
	switch {
	case errors.As(err, &bad):
	case err != nil: // the client left before it sent anything
		return raw, nil
	case name == "" && required:
		bad = &handshakeError{reason: NoName}
	case name != "" && !sameHost(name, host):
		bad = &handshakeError{reason: OtherName, name: name}
	default:
		return raw, nil
	}
	if bad.reason == EncryptedSNI && p.cfg.EncryptedHello != nil && p.cfg.EncryptedHello(target) {
		// The host is listed, and its outer name must still be the host.
		switch {
		case bad.name == "" && required:
			bad = &handshakeError{reason: NoName}
		case bad.name != "" && !sameHost(bad.name, host):
			bad = &handshakeError{reason: OtherName, name: bad.name}
		default:
			bad.passed = true
		}
	}
	if p.cfg.Observe {
		bad.passed = true
	}
	return raw, bad
}

// counted counts the bytes through a connection. It has only the methods of
// net.Conn, so that no copy goes around them.
type counted struct {
	net.Conn
	sent, received atomic.Int64
}

func (c *counted) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.received.Add(int64(n))
	return n, err
}

func (c *counted) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.sent.Add(int64(n))
	return n, err
}

// track keeps a tunnel's connections for Close, unless it has run.
func (p *Proxy) track(conns ...net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		return false
	}
	for _, c := range conns {
		p.tunnels[c] = struct{}{}
	}
	return true
}

func (p *Proxy) untrack(conns ...net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range conns {
		delete(p.tunnels, c)
	}
}

// hopHeaders are meaningful only between a client and its proxy.
var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// forward passes a plain http request on to addr and returns the status the
// client got and the bytes sent to and received from addr.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, addr string) (status int, sent, received int64) {
	// The transport dials on a goroutine of its own, which can end after
	// RoundTrip has returned.
	var up atomic.Pointer[counted]
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			c, err := p.cfg.dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			cc := &counted{Conn: c}
			up.Store(cc)
			return cc, nil
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	out := r.Clone(r.Context())
	out.RequestURI = ""
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	resp, err := tr.RoundTrip(out)
	if err != nil {
		status = refuse(w, &refusalError{http.StatusBadGateway, "cannot connect: " + err.Error()})
	} else {
		for _, h := range hopHeaders {
			resp.Header.Del(h)
		}
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
		resp.Body.Close()
		status = resp.StatusCode
	}
	if cc := up.Load(); cc != nil {
		sent, received = cc.sent.Load(), cc.received.Load()
	}
	return status, sent, received
}
