package policy

import (
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
	"github.com/pogao/agent-sandbox/presets"
)

// loadReal loads a policy with the real presets.
func loadReal(t *testing.T, text string, overlays ...string) (*Policy, error) {
	t.Helper()
	var files []string
	for _, o := range overlays {
		files = append(files, write(t, "overlay.yaml", o))
	}
	doc, err := Loader{Presets: presets.FS}.Load(write(t, "policy.yaml", text), files...)
	if err != nil {
		return nil, err
	}
	return Resolver{Dirs: testDirs}.Resolve(doc)
}

const withProxy = "version: 0\nextends: [base, toolchain/go, toolchain/node]\npackages:\n  proxy: http://127.0.0.1:18181\n"

// docs/package-proxy-plan.md, unit 1: every public registry is denied, on
// every port, whatever a preset allows, and the option is named as the reason.
// The proxy's host and port are allowed, and sum.golang.org stays as the
// preset has it.
func TestPackageProxyClosesTheRegistries(t *testing.T) {
	p, err := loadReal(t, withProxy)
	if err != nil {
		t.Fatal(err)
	}
	hosts := 0
	for _, eco := range Ecosystems {
		for _, host := range eco.Registries {
			host = strings.Replace(host, "*", "index", 1)
			for _, port := range []string{"443", "80", "8443"} {
				hosts++
				d := Decide(p, event.Event{Kind: event.NetConnect, Target: host + ":" + port})
				if d.Allow || d.Reason != ByDeny || !strings.HasPrefix(d.Rule, "packages ") || d.Origin.Line != 4 ||
					!strings.Contains(d.Note, "packages.proxy is set") || !strings.Contains(d.Note, "http://127.0.0.1:18181"+eco.Path) {
					t.Errorf("%s:%s: %+v", host, port, d)
				}
			}
		}
	}
	if hosts != 3*11 {
		t.Errorf("%d hosts checked, want the 11 of the plan on 3 ports", hosts)
	}
	for _, target := range []string{"127.0.0.1:18181", "localhost:18181", "[::1]:18181"} {
		if d := Decide(p, event.Event{Kind: event.NetConnect, Target: target, Busy: true}); !d.Allow || d.Rule != "packages.proxy 127.0.0.1:18181" {
			t.Errorf("%s, in use by the proxy: %+v", target, d)
		}
	}
	check(t, p, []want{
		{event.NetConnect, "sum.golang.org:443", true, ByAllow},
		{event.NetConnect, "notrubygems.org:443", false, ByDefault},
		{event.NetConnect, "api.npmjs.org:443", false, ByDefault},
		{event.NetConnect, "localhost:18182", true, ByAllow}, // toolchain/node's localhost:*, a port the run opened
	})
}

// A run that could listen on the proxy's port while the proxy is down could
// serve packages to every other program that uses it.
func TestPackageProxyIsConnectOnly(t *testing.T) {
	p, err := loadReal(t, "version: 0\nextends: [base, toolchain/go]\npackages: {proxy: 'http://localhost:18181/'}\n")
	if err != nil {
		t.Fatal(err)
	}
	check(t, p, []want{
		{event.NetConnect, "localhost:18181", true, ByAllow},
		{event.NetListen, "localhost:18181", false, ByDeny},
		{event.NetConnect, "localhost:18182", false, ByDefault},
	})
	rule := p.NetAllow[len(p.NetAllow)-1]
	if !rule.ConnectOnly() || rule.Grants(event.Event{Kind: event.NetListen, Target: "localhost:18181"}, glob.Path{}) ||
		!rule.Grants(event.Event{Kind: event.NetConnect, Target: "localhost:18181"}, glob.Path{}) {
		t.Errorf("%s grants more or less than connecting", rule)
	}
	// Nor does a rule that opens the port, or every port, let it listen there.
	for _, allow := range []string{"localhost:18181", "localhost:*"} {
		p, err = loadReal(t, "version: 0\nextends: [base]\nnetwork: {allow: ['"+allow+"']}\npackages: {proxy: 'http://localhost:18181/'}\n")
		if err != nil {
			t.Fatal(err)
		}
		check(t, p, []want{
			{event.NetListen, "localhost:18181", false, ByDeny},
			{event.NetConnect, "localhost:18181", true, ByAllow},
		})
		if d := Decide(p, event.Event{Kind: event.NetListen, Target: "localhost:18181"}); d.Rule != "packages.proxy localhost:18181" || !strings.Contains(d.Note, "in the proxy's place") {
			t.Errorf("%s: %+v", allow, d)
		}
	}
	check(t, p, []want{{event.NetListen, "localhost:18182", true, ByAllow}})
}

func TestPackageProxyOnOtherHosts(t *testing.T) {
	p, err := loadReal(t, "version: 0\nextends: [base]\npackages:\n  proxy: https://pkgs.example.com/base/\n  registries:\n    go: http://10.0.0.5:3000/go\n    cargo: 'http://[::1]:8081/index/'\n")
	if err != nil {
		t.Fatal(err)
	}
	check(t, p, []want{
		{event.NetConnect, "pkgs.example.com:443", true, ByAllow},
		{event.NetConnect, "pkgs.example.com:80", false, ByDefault},
		{event.NetConnect, "10.0.0.5:3000", true, ByAllow},
		{event.NetConnect, "localhost:8081", true, ByAllow},
		{event.NetConnect, "proxy.golang.org:443", false, ByDeny},
	})
	want := map[string]string{
		"npm": "https://pkgs.example.com/base/npm/", "pypi": "https://pkgs.example.com/base/pypi/simple/",
		"rubygems": "https://pkgs.example.com/base/rubygems", "go": "http://10.0.0.5:3000/go", "cargo": "http://[::1]:8081/index/",
	}
	for eco, u := range want {
		if got := p.Packages.URL(eco); got != u {
			t.Errorf("%s: %q, want %q", eco, got, u)
		}
	}
	var sections []string
	for _, r := range p.NetAllow {
		sections = append(sections, r.String())
	}
	if !slices.Equal(sections, []string{"packages.proxy pkgs.example.com:443", "packages.registries.go 10.0.0.5:3000", "packages.registries.cargo [::1]:8081"}) {
		t.Errorf("allow rules %v", sections)
	}
}

// An ecosystem without a URL has no way to download.
func TestPackageRegistriesAlone(t *testing.T) {
	p, err := loadReal(t, "version: 0\nextends: [base, toolchain/go]\npackages: {registries: {npm: 'http://127.0.0.1:4873/'}}\n")
	if err != nil {
		t.Fatal(err)
	}
	check(t, p, []want{
		{event.NetConnect, "localhost:4873", true, ByAllow},
		{event.NetConnect, "registry.npmjs.org:443", false, ByDeny},
		{event.NetConnect, "proxy.golang.org:443", false, ByDeny},
	})
	d := Decide(p, event.Event{Kind: event.NetConnect, Target: "proxy.golang.org:443"})
	if !strings.Contains(d.Note, "packages.registries is set") || !strings.Contains(d.Note, "cannot be downloaded") || d.Origin.Line != 3 {
		t.Errorf("%+v", d)
	}
	if u := p.Packages.URL("go"); u != "" {
		t.Errorf("go has the URL %q", u)
	}
	if hosts := p.Packages.Hosts(); !slices.Equal(hosts, []string{"127.0.0.1:4873"}) {
		t.Errorf("hosts %v", hosts)
	}
}

// Without the option nothing changes.
func TestNoPackageProxyAddsNothing(t *testing.T) {
	text := "version: 0\nextends: [base, toolchain/go, toolchain/node]\nnetwork: {deny: [telemetry.example.com]}\n"
	p, err := loadReal(t, text)
	if err != nil {
		t.Fatal(err)
	}
	if p.Packages != nil || len(p.NetAllow) != 4 || len(p.NetDeny) != 1 {
		t.Errorf("packages %v, %d allows, %d denies", p.Packages, len(p.NetAllow), len(p.NetDeny))
	}
	check(t, p, []want{{event.NetConnect, "registry.npmjs.org:443", true, ByAllow}, {event.NetConnect, "proxy.golang.org:443", true, ByAllow}})
}

func TestPackageURLs(t *testing.T) {
	good := []string{"http://127.0.0.1:8080", "http://localhost:8080/", "https://pkgs.example.com/base", "http://[::1]:8080", "http://10.0.0.5:8080/x/y/", "HTTP://127.0.0.1:1"}
	for _, u := range good {
		if err := CheckPackageURL(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	bad := map[string]string{
		"":                          "empty",
		"127.0.0.1:8080":            "not a URL",
		"ftp://127.0.0.1":           "http:// or https://",
		"http://":                   "needs a host",
		"http:/x":                   "needs a host",
		"http://user:pw@127.0.0.1":  "password",
		"http://token@127.0.0.1":    "password",
		"http://127.0.0.1/?t=1":     "query",
		"http://127.0.0.1/?":        "query",
		"http://127.0.0.1/#x":       "fragment",
		"http://*.example.com":      "one host",
		"http://127.0.0.1:":         "one host",
		"http://127.0.0.1:0":        "port",
		"http://127.0.0.1:99999":    "",
		"http://%31%32%37.0.0.1:80": "",
		"http://127.0.0.1/a b":      "has no place",
		"http://127.0.0.1/\"x":      "has no place",
		"http://exämple.com":        "has no place",
		"http://[::1":               "",
		"http://127.1:80":           "no rule can name",
		"http://[fe80::1%25en0]:80": "one host",
	}
	for u, want := range bad {
		err := CheckPackageURL(u)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want an error with %q", u, err, want)
		}
	}
}

func TestPackageLoadErrors(t *testing.T) {
	for text, want := range map[string]string{
		"packages: {proxy: 'https://registry.npmjs.org'}":                                   "policy.yaml:3:19: \"https://registry.npmjs.org\" leads to registry.npmjs.org, a public registry",
		"packages: {registries: {go: 'https://proxy.golang.org'}}":                          "a public registry",
		"packages: {registries: {rubygems: 'https://index.rubygems.org/'}}":                 "leads to *.rubygems.org",
		"packages: {proxy: 'http://localhost:8080'}\nnetwork: {deny: ['localhost:8080']}":   "network.deny localhost:8080 at",
		"packages: {proxy: 'http://127.0.0.1:8080'}\nnetwork: {deny: ['localhost:*']}":      "so the run could not reach the proxy",
		"packages: {proxy: 'https://pkgs.example.com'}\nnetwork: {deny: ['*.example.com']}": "network.deny *.example.com",
		"packages: {proxy: 'http://user:secret@127.0.0.1:8080'}":                            "policy.yaml:3:19: packages.proxy",
		"packages: {registries: {maven: 'http://127.0.0.1:8080'}}":                          "unknown key \"maven\"",
		"packages: {proxy: ''}":                      "is empty",
		"packages: {proxy: [http://127.0.0.1:8080]}": "must be a string",
		"packages: {registries: {npm: 'http://127.0.0.1:1/', npm: 'http://127.0.0.1:2/'}}": "already defined",
		"packages: {proxy: 'http://127.0.0.1:8080', proxy: 'http://127.0.0.1:8081'}":       "already defined",
		"packages: {proxy: 'http://pkgs.example.com', mirror: x}":                          "unknown key \"mirror\" in packages; allowed keys are proxy, registries",
	} {
		_, err := loadReal(t, "version: 0\nextends: [base]\n"+text+"\n")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s:\ngot %v\nwant %q", text, err, want)
		}
	}
}

// The last file that sets a value wins, key by key, and no file can unset one
// that a file it extends has set. A preset never replaces what a file set.
func TestPackageProxyMerges(t *testing.T) {
	presets := fstest.MapFS{
		"base.yaml":   {Data: []byte("version: 0\nexec: {default: allow}\n")},
		"mirror.yaml": {Data: []byte("version: 0\npackages: {proxy: 'http://127.0.0.1:9999', registries: {npm: 'http://127.0.0.1:9998/'}}\n")},
	}
	dir := t.TempDir()
	team := dir + "/team.yaml"
	writeAt(t, team, "version: 0\nextends: [base]\npackages: {proxy: 'http://127.0.0.1:1000', registries: {go: 'http://127.0.0.1:1001/go'}}\n")
	load := func(text string, overlays ...string) *Packages {
		t.Helper()
		file := dir + "/policy.yaml"
		writeAt(t, file, text)
		var files []string
		for i, o := range overlays {
			f := dir + "/overlay" + string(rune('a'+i)) + ".yaml"
			writeAt(t, f, o)
			files = append(files, f)
		}
		doc, err := Loader{Presets: presets}.Load(file, files...)
		if err != nil {
			t.Fatal(err)
		}
		p, err := Resolver{Dirs: testDirs}.Resolve(doc)
		if err != nil {
			t.Fatal(err)
		}
		return p.Packages
	}
	urls := func(k *Packages) string {
		var out []string
		for _, eco := range Ecosystems {
			out = append(out, eco.Name+"="+k.URL(eco.Name))
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct {
		name, text string
		overlays   []string
		want       string
	}{
		{"extended", "version: 0\nextends: [./team.yaml]\n", nil,
			"npm=http://127.0.0.1:1000/npm/ pypi=http://127.0.0.1:1000/pypi/simple/ rubygems=http://127.0.0.1:1000/rubygems go=http://127.0.0.1:1001/go cargo=http://127.0.0.1:1000/cargo/index/"},
		{"replaced by the file that extends", "version: 0\nextends: [./team.yaml]\npackages: {proxy: 'http://127.0.0.1:2000'}\n", nil,
			"npm=http://127.0.0.1:2000/npm/ pypi=http://127.0.0.1:2000/pypi/simple/ rubygems=http://127.0.0.1:2000/rubygems go=http://127.0.0.1:1001/go cargo=http://127.0.0.1:2000/cargo/index/"},
		{"an overlay has the last word", "version: 0\nextends: [./team.yaml]\n", []string{"version: 0\npackages: {registries: {go: 'http://127.0.0.1:3000/go', cargo: 'http://127.0.0.1:3001/'}}\n"},
			"npm=http://127.0.0.1:1000/npm/ pypi=http://127.0.0.1:1000/pypi/simple/ rubygems=http://127.0.0.1:1000/rubygems go=http://127.0.0.1:3000/go cargo=http://127.0.0.1:3001/"},
		{"a preset fills in only what no file set", "version: 0\nextends: [./team.yaml]\n", []string{"version: 0\nextends: [mirror]\n"},
			"npm=http://127.0.0.1:9998/ pypi=http://127.0.0.1:1000/pypi/simple/ rubygems=http://127.0.0.1:1000/rubygems go=http://127.0.0.1:1001/go cargo=http://127.0.0.1:1000/cargo/index/"},
	} {
		if got := urls(load(c.text, c.overlays...)); got != c.want {
			t.Errorf("%s:\ngot  %s\nwant %s", c.name, got, c.want)
		}
	}
}

func TestSetPackageProxy(t *testing.T) {
	doc, err := Loader{Presets: testPresets}.Load(write(t, "policy.yaml", "version: 0\nextends: [base]\npackages: {proxy: 'http://127.0.0.1:1', registries: {go: 'http://127.0.0.1:2/go'}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	flag := Origin{File: "--package-proxy"}
	if err := doc.SetPackageProxy("http://user:pw@127.0.0.1:3", flag); err == nil || !strings.HasPrefix(err.Error(), "--package-proxy ") {
		t.Errorf("a bad URL from the flag: %v", err)
	}
	if err := doc.SetPackageProxy("http://127.0.0.1:3", flag); err != nil {
		t.Fatal(err)
	}
	p, err := Resolver{Dirs: testDirs}.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	if p.Packages.URL("npm") != "http://127.0.0.1:3/npm/" || p.Packages.URL("go") != "http://127.0.0.1:2/go" {
		t.Errorf("%v", p.Packages.URLs)
	}
	d := Decide(p, event.Event{Kind: event.NetConnect, Target: "registry.npmjs.org:443"})
	if d.Origin != flag {
		t.Errorf("the deny is put down to %s, want the flag", d.Origin)
	}
}

func writeAt(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}
