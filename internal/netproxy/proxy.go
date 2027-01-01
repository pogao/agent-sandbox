// Package netproxy is the local HTTP and CONNECT proxy that all non-loopback
// traffic of a run goes through. It records every host and refuses the ones the
// policy does not allow. It does not look inside TLS.
package netproxy

import (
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
	"time"

	"github.com/pogao/agent-sandbox/internal/event"
)

// Config says what the proxy lets through.
type Config struct {
	// Allow decides one "host:port". Nil allows every host.
	Allow func(target string) bool
	// AllowLiteral reports whether a target may resolve to a private address:
	// true only when the policy lists the address itself.
	AllowLiteral func(target string) bool

	// resolve and dial are replaced in tests.
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Proxy listens on loopback until closed.
type Proxy struct {
	cfg    Config
	ln     net.Listener
	server *http.Server

	mu      sync.Mutex
	index   map[event.Record]int
	records []event.Record
	paid    []string
	tunnels map[net.Conn]struct{}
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

// Close stops the proxy and every open tunnel.
func (p *Proxy) Close() error {
	err := p.server.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for c := range p.tunnels {
		c.Close()
	}
	return err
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

func (p *Proxy) serve(w http.ResponseWriter, r *http.Request) {
	target, err := requestTarget(r)
	if err != nil {
		http.Error(w, "asbx proxy: "+err.Error(), http.StatusBadRequest)
		return
	}
	addr, refusal := p.admit(r.Context(), target)
	if refusal != nil {
		refuse(w, refusal)
		return
	}
	if r.Method == http.MethodConnect {
		p.tunnel(w, r, addr)
		return
	}
	p.forward(w, r, addr)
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
	return net.JoinHostPort(host, port), nil
}

// refusalError explains a refused connection to the client.
type refusalError struct {
	status int
	msg    string
}

func (e *refusalError) Error() string { return e.msg }

func refuse(w http.ResponseWriter, err error) {
	status := http.StatusForbidden
	var re *refusalError
	if errors.As(err, &re) {
		status = re.status
	}
	w.Header().Set("X-Asbx", "refused")
	http.Error(w, "asbx: "+err.Error(), status)
}

// admit applies the cost guard, the policy, and the private-address check, and
// returns the vetted address to dial. Dialing that address, not the name,
// means a second lookup cannot give a different answer.
func (p *Proxy) admit(ctx context.Context, target string) (string, error) {
	host, port, _ := net.SplitHostPort(target)
	deny := func(format string, args ...any) (string, error) {
		p.record(event.OpProxyConnect, target, event.Deny)
		return "", &refusalError{http.StatusForbidden, fmt.Sprintf(format, args...)}
	}
	if IsPaidHost(host) {
		p.record(event.OpProxyPaid, target, event.Deny)
		return "", &refusalError{http.StatusForbidden, host + " belongs to a paid model provider, and this build never allows those"}
	}
	if p.cfg.Allow != nil && !p.cfg.Allow(target) {
		return deny("%s is not allowed by the sandbox policy (network.allow)", target)
	}
	addrs := []netip.Addr{}
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, a)
	} else {
		if addrs, err = p.cfg.resolve(ctx, host); err != nil || len(addrs) == 0 {
			p.record(event.OpProxyConnect, target, event.Allow)
			return "", &refusalError{http.StatusBadGateway, "cannot resolve " + host}
		}
	}
	for _, a := range addrs {
		if local(a) && (p.cfg.AllowLiteral == nil || !p.cfg.AllowLiteral(target)) {
			if _, err := netip.ParseAddr(host); err != nil {
				p.record(event.OpProxyLocal, target, event.Deny)
				return "", &refusalError{http.StatusForbidden, host + " leads to this machine or the local network"}
			}
			return deny("%s is an address on this machine or the local network", host)
		}
	}
	p.record(event.OpProxyConnect, target, event.Allow)
	return net.JoinHostPort(addrs[0].Unmap().String(), port), nil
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

func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request, addr string) {
	up, err := p.cfg.dial(r.Context(), "tcp", addr)
	if err != nil {
		refuse(w, &refusalError{http.StatusBadGateway, "cannot connect: " + err.Error()})
		return
	}
	defer up.Close()
	client, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	p.track(client, up)
	defer p.untrack(client, up)
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	pipe := func(dst net.Conn, src io.Reader) {
		io.Copy(dst, src)
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(up, buf) // buf holds anything the client sent early
	go pipe(client, up)
	<-done
	<-done
}

func (p *Proxy) track(conns ...net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range conns {
		p.tunnels[c] = struct{}{}
	}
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

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, addr string) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return p.cfg.dial(ctx, network, addr)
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
		refuse(w, &refusalError{http.StatusBadGateway, "cannot connect: " + err.Error()})
		return
	}
	defer resp.Body.Close()
	for _, h := range hopHeaders {
		resp.Header.Del(h)
	}
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}
