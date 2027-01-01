package policy

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
)

// Ecosystem is one kind of package that a package proxy serves.
type Ecosystem struct {
	// Name is the key under packages.registries.
	Name string
	// Path is where a proxy with pkgwarden's layout serves it, below its base
	// URL.
	Path string
	// Registries are the hosts that its clients download from when nothing
	// else is configured. With a package proxy they are closed on every port.
	Registries []string
	// What names the registry for people.
	What string
}

// Ecosystems are the five that pkgwarden serves (docs/package-proxy-plan.md).
// The hosts are the defaults of the clients and nothing else; default deny
// covers the rest.
var Ecosystems = []Ecosystem{
	{"npm", "/npm/", []string{"registry.npmjs.org", "registry.yarnpkg.com"}, "npm registry"},
	{"pypi", "/pypi/simple/", []string{"pypi.org", "files.pythonhosted.org", "pypi.python.org"}, "Python Package Index"},
	{"rubygems", "/rubygems", []string{"rubygems.org", "*.rubygems.org"}, "RubyGems registry"},
	{"go", "/go", []string{"proxy.golang.org"}, "Go module proxy"},
	{"cargo", "/cargo/index/", []string{"crates.io", "index.crates.io", "static.crates.io"}, "crates.io registry"},
}

// EcosystemOf returns the ecosystem whose public registry a host is.
func EcosystemOf(host string) (Ecosystem, bool) {
	host = canonHost(host)
	for _, eco := range Ecosystems {
		for _, r := range eco.Registries {
			if h := anyPort(r); h.Match(host+":443", false) {
				return eco, true
			}
		}
	}
	return Ecosystem{}, false
}

// Packages is the package proxy of a resolved policy: the only way the run
// can download dependencies. Nil means none.
type Packages struct {
	// Proxy and Registries are the settings as written.
	Proxy      Text
	Registries []Setting
	// URLs holds the URL of each ecosystem that has one, by name, with where
	// it was written. An ecosystem without one has no way to download.
	URLs map[string]Text
	// sections says for each URL which key gave it.
	sections map[string]string
}

// Key names the setting that gave an ecosystem its URL: packages.proxy, or
// packages.registries.NAME. "" means it has none.
func (k *Packages) Key(ecosystem string) string {
	if k == nil {
		return ""
	}
	return k.sections[ecosystem]
}

// URL returns the URL of an ecosystem, or "".
func (k *Packages) URL(ecosystem string) string {
	if k == nil {
		return ""
	}
	return k.URLs[ecosystem].Value
}

// Hosts lists the "host:port" of every URL in use, once each, in the order of
// Ecosystems.
func (k *Packages) Hosts() []string {
	var out []string
	for _, eco := range Ecosystems {
		if u, ok := k.URLs[eco.Name]; ok {
			if t := urlTarget(u.Value); !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
	}
	return out
}

// CheckPackageURL accepts the URL of a package proxy: http or https, a host,
// and optionally a port and a path. A credential would reach the agent
// through its environment, so a URL may not hold one.
func CheckPackageURL(s string) error {
	if s == "" {
		return errors.New("is empty; give the URL of the proxy, as in http://127.0.0.1:8080")
	}
	if i := strings.IndexFunc(s, func(c rune) bool { return c <= ' ' || c >= 0x7f || strings.ContainsRune("\"'\\<>^`{|}", c) }); i >= 0 {
		return fmt.Errorf("holds %q, which has no place in a URL", s[i:i+1])
	}
	u, err := url.Parse(s)
	if err != nil {
		return errors.New("is not a URL; write it as in http://127.0.0.1:8080")
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return errors.New("must start with http:// or https://")
	case u.Opaque != "" || u.Host == "":
		return errors.New("needs a host, as in http://127.0.0.1:8080")
	case u.User != nil:
		return errors.New("holds a user name or a password, which would reach the agent through its environment; a proxy that needs a token is not supported")
	case u.RawQuery != "" || u.ForceQuery:
		return errors.New("may not have a query (?...)")
	case u.Fragment != "" || strings.Contains(s, "#"):
		return errors.New("may not have a fragment (#...)")
	case strings.ContainsAny(u.Host, "%*") || strings.HasSuffix(u.Host, ":"):
		return errors.New("needs one host, written plainly, and a port after a colon if it has one")
	}
	h, err := ParseHost(urlTarget(s))
	if err != nil {
		return fmt.Errorf("has a host that no rule can name: %v", err)
	}
	if _, _, ok := h.Name(); !ok {
		if _, local := h.Loopback(); !local {
			return errors.New("needs one host")
		}
	}
	return nil
}

// urlTarget returns the "host:port" that a checked URL connects to.
func urlTarget(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// anyPort is a network rule for a host, or "*.suffix", on every port. Rules
// written in a policy cannot say this; only the package proxy needs it.
func anyPort(host string) HostPattern {
	h, err := ParseHost(host)
	if err != nil {
		panic("policy: bad registry host " + host)
	}
	h.port = 0
	return h
}

// The sections of the rules that a package proxy adds. ProxySection prefixes
// those that allow the proxy; they allow connecting and nothing else.
const (
	RegistrySection = "packages"
	ProxySection    = "packages."
)

// ConnectOnly reports an allow rule that lets the run connect but not listen:
// the host and port of a package proxy. Listening there is denied whatever
// else allows it: a run that could listen on a local proxy's port while the
// proxy is down could serve packages to whatever else uses that proxy.
func (r Rule) ConnectOnly() bool { return strings.HasPrefix(r.Section, ProxySection) }

// packages resolves the package proxy: the URL of each ecosystem, an allow for
// the host and port of each, and a deny for every public registry, on every
// port, whether or not its ecosystem has a URL. Deny beats allow, so a preset
// that lists a registry no longer opens it.
func (r *resolver) packages(d *Document, p *Policy) {
	if d.PackageProxy.Value == "" && len(d.PackageRegistries) == 0 {
		return
	}
	k := &Packages{Proxy: d.PackageProxy, Registries: d.PackageRegistries, URLs: map[string]Text{}, sections: map[string]string{}}
	on := d.PackageProxy.Origin // where the option was switched on, for the deny rules
	if base := d.PackageProxy.Value; base != "" {
		for _, eco := range Ecosystems {
			k.URLs[eco.Name] = Text{strings.TrimRight(base, "/") + eco.Path, d.PackageProxy.Origin}
			k.sections[eco.Name] = ProxySection + "proxy"
		}
	} else {
		on = d.PackageRegistries[0].Value.Origin
	}
	for _, s := range d.PackageRegistries { // an entry replaces what proxy gives
		k.URLs[s.Name.Value] = s.Value
		k.sections[s.Name.Value] = ProxySection + "registries." + s.Name.Value
	}
	p.Packages = k

	var closed []Rule
	for _, eco := range Ecosystems {
		for _, host := range eco.Registries {
			closed = append(closed, Rule{Section: RegistrySection, Text: host, Origin: on, Host: anyPort(host)})
		}
	}
	// Only the hosts of URLs in use: a proxy that every entry of registries
	// replaces is not opened.
	seen := map[string]bool{}
	for _, eco := range Ecosystems {
		u, ok := k.URLs[eco.Name]
		target := urlTarget(u.Value)
		if !ok || seen[target] {
			continue
		}
		seen[target] = true
		written := u.Value
		if k.sections[eco.Name] == ProxySection+"proxy" {
			written = d.PackageProxy.Value
		}
		h, err := ParseHost(target)
		if err != nil { // CheckPackageURL accepted it when the file was read
			r.fail(u.Origin, "%q: %v", written, err)
			continue
		}
		for _, c := range closed {
			if c.Host.Match(target, false) {
				r.fail(u.Origin, "%q leads to %s, a public registry that a package proxy closes; give the address of the proxy", written, c.Text)
			}
		}
		for _, deny := range p.NetDeny {
			if deny.Host.Match(target, false) {
				r.fail(u.Origin, "%q: %s at %s denies %s, so the run could not reach the proxy; remove one of the two", written, deny, deny.Origin, target)
			}
		}
		p.NetAllow = append(p.NetAllow, Rule{Section: k.sections[eco.Name], Text: target, Origin: u.Origin, Host: h})
	}
	p.NetDeny = append(p.NetDeny, closed...)
}

// closedNote explains why a public registry was refused.
func (k *Packages) closedNote(registry string) string {
	i := slices.IndexFunc(Ecosystems, func(e Ecosystem) bool { return slices.Contains(e.Registries, registry) })
	if i < 0 {
		return ""
	}
	eco, key := Ecosystems[i], "packages.proxy"
	if k.Proxy.Value == "" {
		key = "packages.registries"
	}
	if u := k.URL(eco.Name); u != "" {
		return fmt.Sprintf("the public %s, closed because %s is set: %s packages come only through %s", eco.What, key, eco.Name, u)
	}
	return fmt.Sprintf("the public %s, closed because %s is set; packages.registries has no URL for %s, so its packages cannot be downloaded", eco.What, key, eco.Name)
}

// ClientEnv gives the variables that point each ecosystem's clients at its
// URL (docs/package-proxy-plan.md, "The client settings"). gemrc is the file
// that GEMRC names; asbx writes it. Cargo has no variable: it needs a file.
func (k *Packages) ClientEnv(gemrc string) map[string]string {
	env := map[string]string{}
	if k == nil {
		return env
	}
	if u := k.URL("go"); u != "" {
		env["GOPROXY"] = u // with no ",direct": what the proxy refuses stays refused
	}
	if u := k.URL("npm"); u != "" {
		env["npm_config_registry"] = u      // npm, and pnpm before 12
		env["pnpm_config_registry"] = u     // pnpm 12, which ignores npm_config_registry
		env["YARN_REGISTRY"] = u            // Yarn 1, which ignores npm_config_registry
		env["YARN_NPM_REGISTRY_SERVER"] = u // Yarn 2 and later
		env["BUN_CONFIG_REGISTRY"] = u
		if host, plain, _ := plainHTTP(u); plain {
			env["YARN_UNSAFE_HTTP_WHITELIST"] = host // Yarn 2 and later refuse http to any other host
		}
	}
	if u := k.URL("pypi"); u != "" {
		env["PIP_INDEX_URL"] = u
		env["UV_DEFAULT_INDEX"] = u
		if _, plain, loopback := plainHTTP(u); plain && !loopback {
			env["PIP_TRUSTED_HOST"] = hostPort(u) // pip refuses http except to loopback
		}
	}
	if u := k.URL("rubygems"); u != "" {
		env["BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/"] = strings.TrimRight(u, "/")
		env["GEMRC"] = gemrc
	}
	return env
}

// RunProxyVars names the variables that carry the run's own proxy, for a
// package proxy that is not on loopback. Yarn 2 and later ignore HTTPS_PROXY
// and connect on their own, which the sandbox refuses for every host but
// loopback; through the run's proxy they reach the package proxy, and the
// policy decides as for any other client. On loopback they connect directly,
// as the profile allows, and the run's proxy would refuse a name such as
// localhost.
func (k *Packages) RunProxyVars() []string {
	if k == nil {
		return nil
	}
	u := k.URL("npm")
	if u == "" {
		return nil
	}
	if h, err := ParseHost(urlTarget(u)); err == nil {
		if _, loopback := h.Loopback(); loopback {
			return nil
		}
	}
	return []string{"YARN_HTTP_PROXY", "YARN_HTTPS_PROXY"}
}

// ClientVars names every variable that ClientEnv may set.
var ClientVars = []string{
	"GOPROXY", "npm_config_registry", "pnpm_config_registry", "YARN_REGISTRY", "YARN_NPM_REGISTRY_SERVER", "BUN_CONFIG_REGISTRY",
	"YARN_UNSAFE_HTTP_WHITELIST", "PIP_INDEX_URL", "UV_DEFAULT_INDEX", "PIP_TRUSTED_HOST",
	"BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/", "GEMRC",
}

// plainHTTP reports a URL that is not https, with its host, and whether that
// host is this machine.
func plainHTTP(s string) (host string, plain, loopback bool) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" {
		return "", false, false
	}
	h, err := ParseHost(urlTarget(s))
	_, loopback = h.Loopback()
	return u.Hostname(), true, err == nil && loopback
}

func hostPort(s string) string {
	u, _ := url.Parse(s)
	return u.Host
}

// PlainHTTPRemote reports a URL in use that goes over http to another
// machine, where anybody on the way can read and change what is installed.
func (k *Packages) PlainHTTPRemote() []Text {
	var out []Text
	for _, eco := range Ecosystems {
		if u, ok := k.URLs[eco.Name]; ok {
			if _, plain, loopback := plainHTTP(u.Value); plain && !loopback && !slices.ContainsFunc(out, func(t Text) bool { return hostPort(t.Value) == hostPort(u.Value) }) {
				out = append(out, u)
			}
		}
	}
	return out
}
