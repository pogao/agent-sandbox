package generate

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// firstEphemeral is where the system starts to number ports it picks itself.
const firstEphemeral = 49152

func (s *study) network(accesses []*access) []Proposal {
	var out []Proposal
	var sockets, loopback []*access
	hosts := map[hostPort][]*access{}
	for _, a := range accesses {
		if strings.HasPrefix(a.Target, "unix:") {
			sockets = append(sockets, a)
			continue
		}
		if _, ok := loopbackPort(a.Target); ok {
			loopback = append(loopback, a)
			continue
		}
		host, port, _ := cutPort(a.Target)
		h := hostPort{strings.TrimSuffix(host, "."), port}
		hosts[h] = append(hosts[h], a)
	}

	g := grower{study: s, Thresholds: s.Thresholds, section: "network.allow", write: true}
	for _, p := range g.grow(sockets) {
		p.Pattern = "unix:" + p.Pattern
		out = append(out, p)
	}
	out = append(out, s.loopback(loopback)...)
	return append(out, s.hosts(hosts)...)
}

// loopback grants every port the run opened itself with one entry, because
// most of those numbers are different in the next run.
func (s *study) loopback(accesses []*access) []Proposal {
	own := false
	fixed := map[int][]*access{}
	for _, a := range accesses {
		port, _ := loopbackPort(a.Target)
		own = own || s.ownPort(a)
		fixed[port] = append(fixed[port], a)
	}
	if own {
		return []Proposal{{Section: "network.allow", Pattern: "localhost:*", Why: "ports the run opens itself", from: accesses}}
	}
	var out []Proposal
	for port, from := range fixed {
		out = append(out, Proposal{Section: "network.allow", Pattern: "localhost:" + strconv.Itoa(port), from: from})
	}
	return out
}

func (s *study) ownPort(a *access) bool {
	port, _ := loopbackPort(a.Target)
	return a.Kind == event.NetListen || port == 0 || port >= firstEphemeral || s.runs[a.run].listened["localhost:"+strconv.Itoa(port)]
}

type hostPort struct {
	host string
	port int
}

func (h hostPort) String() string {
	if h.port == 443 {
		return h.host
	}
	return h.host + ":" + strconv.Itoa(h.port)
}

func (s *study) hosts(hosts map[hostPort][]*access) []Proposal {
	below := map[hostPort][]hostPort{}
	for h := range hosts {
		for _, suffix := range suffixes(h.host) {
			k := hostPort{suffix, h.port}
			below[k] = append(below[k], h)
		}
	}
	// The longest suffix that has enough names below it wins.
	byDepth := slices.SortedFunc(maps.Keys(below), func(a, b hostPort) int {
		return cmp.Or(cmp.Compare(strings.Count(b.host, "."), strings.Count(a.host, ".")), cmp.Compare(a.host, b.host), cmp.Compare(a.port, b.port))
	})
	var out []Proposal
	for _, suffix := range byDepth {
		var from []*access
		names := 0
		for _, h := range below[suffix] {
			if hosts[h] != nil {
				names++
				from = append(from, hosts[h]...)
			}
		}
		if s.Subdomains == 0 || names < s.Subdomains {
			continue
		}
		for _, h := range below[suffix] {
			delete(hosts, h)
		}
		out = append(out, Proposal{Section: "network.allow", Pattern: "*." + suffix.String(), Why: fmt.Sprintf("%d names under this domain were used", names), from: from})
	}
	for h, from := range hosts {
		out = append(out, Proposal{Section: "network.allow", Pattern: h.String(), from: from})
	}
	return out
}

// suffixes lists the domains above a host that one owner controls.
func suffixes(host string) []string {
	var out []string
	for {
		_, rest, ok := strings.Cut(host, ".")
		if !ok || isShared(rest) {
			return out
		}
		out = append(out, rest)
		host = rest
	}
}

// sharedDomains hand out names below them to anybody, so "*." in front of one
// would let data go to anyone. The list is short on purpose; a full one would
// need the public suffix list.
var sharedDomains = strings.Fields(`
	appspot.com azureedge.net azurewebsites.net blob.core.windows.net cloudapp.net cloudfront.net
	core.windows.net digitaloceanspaces.com fastly.net firebaseapp.com firebaseio.com fly.dev github.io gitlab.io
	googleapis.com googleusercontent.com herokuapp.com netlify.app ngrok.app ngrok.io onrender.com pages.dev r2.dev
	run.app supabase.co vercel.app web.app windows.net workers.dev`)

func isShared(domain string) bool {
	labels := strings.Split(domain, ".")
	if len(labels) < 2 || slices.Contains(sharedDomains, domain) || strings.HasSuffix("."+domain, ".amazonaws.com") {
		return true
	}
	// "co.uk", "com.br", and the like.
	return len(labels) == 2 && len(labels[1]) == 2 && slices.Contains([]string{"ac", "co", "com", "edu", "go", "gov", "ne", "net", "or", "org"}, labels[0])
}

// domainFor finds the nearest domain that holds a host and at least one more
// name that is allowed or asked for already.
func domainFor(target string, others []string) (string, bool) {
	host, port, _ := cutPort(target)
	for _, suffix := range suffixes(host) {
		pattern := "*." + hostPort{suffix, port}.String()
		h, err := policy.ParseHost(pattern)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(others, func(o string) bool { return o != target && h.Match(o, false) }) {
			return pattern, true
		}
	}
	return "", false
}
