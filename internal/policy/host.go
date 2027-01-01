package policy

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

const defaultPort = 443

// HostPattern is a parsed network entry.
//
//	example.com          one host, port 443
//	example.com:80       one host, one port
//	*.example.com        subdomains, not example.com itself
//	*                    any host name, never an IP literal
//	192.0.2.7:8443       one IP literal
//	localhost:8080       one loopback port, to connect to or listen on
//	localhost:*          any loopback port this run opened itself
//	unix:/path           a Unix-domain socket; the path may hold wildcards
type HostPattern struct {
	host   string // exact name, or ".suffix" for "*.suffix", or "*"
	port   int    // 0 means any, only for localhost
	unix   glob.Pattern
	isUnix bool
}

// ParseHost reads a network entry other than unix:.
func ParseHost(s string) (HostPattern, error) {
	if s != strings.TrimSpace(s) || s == "" {
		return HostPattern{}, errors.New("write a host name, as in example.com or example.com:8080")
	}
	if strings.Contains(s, "://") {
		return HostPattern{}, errors.New("write only the host, without a scheme such as https://")
	}
	if strings.Contains(s, "/") {
		return HostPattern{}, errors.New("rules cover whole hosts; remove the path")
	}
	host, port, err := splitHostPort(s)
	if err != nil {
		return HostPattern{}, err
	}
	host = canonHost(host)
	if host == "localhost" {
		if port < 0 {
			return HostPattern{}, errors.New("a loopback entry needs a port, as in localhost:8080, or localhost:* for ports this run opens itself")
		}
		return HostPattern{host: host, port: port}, nil
	}
	if port == 0 {
		return HostPattern{}, errors.New(`":*" works only with localhost; name the port`)
	}
	if port < 0 {
		port = defaultPort
	}
	if host == "*" {
		return HostPattern{host: "*", port: port}, nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return HostPattern{host: host, port: port}, nil
	}
	name := host
	if rest, ok := strings.CutPrefix(host, "*."); ok {
		name, host = rest, "."+rest
	}
	if !validHost(name) {
		return HostPattern{}, errors.New(`not a host name; a wildcard may only be the whole first label, as in "*.example.com"`)
	}
	return HostPattern{host: host, port: port}, nil
}

// splitHostPort returns port -1 when none is given and 0 for "*".
func splitHostPort(s string) (string, int, error) {
	host, port := s, ""
	switch {
	case strings.HasPrefix(s, "["):
		h, rest, ok := strings.Cut(s[1:], "]")
		if !ok || (rest != "" && rest[0] != ':') {
			return "", 0, errors.New("write an IPv6 literal as [::1]:443")
		}
		host, port = h, strings.TrimPrefix(rest, ":")
	case strings.Count(s, ":") == 1:
		host, port, _ = strings.Cut(s, ":")
		if port == "" {
			return "", 0, errors.New("the port after \":\" is missing")
		}
	}
	switch port {
	case "":
		return host, -1, nil
	case "*":
		return host, 0, nil
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, errors.New("the port must be a number from 1 to 65535")
	}
	return host, n, nil
}

// canonHost lowercases a host, drops a trailing dot, writes IP literals in
// their standard form, and gives every loopback spelling one name.
func canonHost(h string) string {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		if a.IsLoopback() || a.IsUnspecified() { // connecting to 0.0.0.0 reaches this machine
			return "localhost"
		}
		return a.String()
	}
	if strings.HasSuffix(h, ".localhost") {
		return "localhost"
	}
	return h
}

// validHost accepts host names. A name whose last label is a number is not one:
// resolvers read it as an address, so "127.1" and "0x7f000001" are loopback.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	last := h[strings.LastIndexByte(h, '.')+1:]
	if _, err := strconv.ParseUint(last, 0, 64); err == nil || strings.Trim(last, "0123456789") == "" {
		return false
	}
	for label := range strings.SplitSeq(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c != '-' && c != '_' && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') {
				return false
			}
		}
	}
	return true
}

// Match reports whether an event target is covered. Busy marks a loopback port
// that was in use before the run, which "localhost:*" does not cover.
func (h HostPattern) Match(target string, busy bool) bool {
	if path, ok := strings.CutPrefix(target, "unix:"); ok {
		return h.isUnix && h.unix.Match(path)
	}
	if h.isUnix {
		return false
	}
	i := strings.LastIndexByte(target, ':')
	if i < 0 {
		return false
	}
	port, err := strconv.Atoi(target[i+1:])
	if err != nil {
		return false
	}
	host := canonHost(target[:i])
	if h.host == "localhost" || host == "localhost" {
		return h.host == host && (h.port == port || h.port == 0 && !busy)
	}
	// Port 0 is every port. ParseHost gives it only to localhost, so only the
	// rules of a package proxy have it here.
	if host == "direct" || h.port != 0 && h.port != port {
		return false
	}
	switch {
	case h.host == host:
		return true
	case !validHost(host):
		return false // an address in some spelling, or a name no rule can hold
	case h.host == "*":
		return true
	case h.host[0] == '.':
		return strings.HasSuffix(host, h.host)
	}
	return false
}

// AnyHost reports a bare "*".
func (h HostPattern) AnyHost() bool { return h.host == "*" }

// Wildcard returns the suffix of a "*.suffix" entry.
func (h HostPattern) Wildcard() (string, bool) { return strings.CutPrefix(h.host, ".") }

// Loopback returns the port of a localhost entry; 0 means "*".
func (h HostPattern) Loopback() (port int, ok bool) { return h.port, h.host == "localhost" }

// Unix returns the path pattern of a unix: entry.
func (h HostPattern) Unix() (glob.Pattern, bool) { return h.unix, h.isUnix }

// Name returns the exact host and port of an entry with no wildcard.
func (h HostPattern) Name() (host string, port int, ok bool) {
	ok = !h.isUnix && h.host != "*" && !strings.HasPrefix(h.host, ".") && h.host != "localhost"
	return h.host, h.port, ok
}

// sharedDomains hand out names below them to anybody, so "*." in front of one
// would let data go to anyone. The list is short on purpose; a full one would
// need the public suffix list.
var sharedDomains = strings.Fields(`
	appspot.com azureedge.net azurewebsites.net blob.core.windows.net cloudapp.net cloudfront.net
	core.windows.net digitaloceanspaces.com fastly.net firebaseapp.com firebaseio.com fly.dev github.io gitlab.io
	googleapis.com googleusercontent.com herokuapp.com netlify.app ngrok.app ngrok.io onrender.com pages.dev r2.dev
	run.app supabase.co vercel.app web.app windows.net workers.dev`)

// SharedDomain reports whether anybody can get a name below a domain: a
// top-level domain, a second-level one such as co.uk, or a hosting service.
func SharedDomain(domain string) bool {
	labels := strings.Split(domain, ".")
	if len(labels) < 2 || slices.Contains(sharedDomains, domain) || strings.HasSuffix("."+domain, ".amazonaws.com") {
		return true
	}
	// "co.uk", "com.br", and the like.
	return len(labels) == 2 && len(labels[1]) == 2 && slices.Contains([]string{"ac", "co", "com", "edu", "go", "gov", "ne", "net", "or", "org"}, labels[0])
}
