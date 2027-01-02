package main

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// docs/package-proxy-plan.md, unit 1, offline: explain denies every public
// registry and names the option, allows the proxy's host and port, and leaves
// sum.golang.org as toolchain/go has it.
func TestExplainPackageProxy(t *testing.T) {
	s := newSandbox(t)
	file := s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base, toolchain/go, toolchain/node]\npackages:\n  proxy: http://127.0.0.1:18181\n")
	explain := func(kind, target string) (string, int) {
		t.Helper()
		return output(t, policyExplain, "--policy", file, "--workspace", s.dirs.Workspace, kind, target)
	}
	for _, eco := range policy.Ecosystems {
		for _, host := range eco.Registries {
			host = strings.Replace(host, "*", "index", 1)
			out, code := explain("net.connect", host)
			if code != 1 || !strings.Contains(out, "deny rule: packages ") || !strings.Contains(out, "policy.yaml:4:10") || !strings.Contains(out, "closed because packages.proxy is set") {
				t.Errorf("%s: exit %d\n%s", host, code, out)
			}
		}
	}
	if out, code := explain("net.connect", "sum.golang.org"); code != 0 || !strings.Contains(out, "preset:toolchain/go") {
		t.Errorf("sum.golang.org: exit %d\n%s", code, out)
	}
	// explain cannot know that the proxy's port is in use, so toolchain/node's
	// localhost:* may answer first. Both allow it.
	if out, code := explain("net.connect", "127.0.0.1:18181"); code != 0 {
		t.Errorf("the proxy: exit %d\n%s", code, out)
	}
	file = s.write(s.dirs.Tmp+"/go.yaml", "version: 0\nextends: [base, toolchain/go]\npackages:\n  proxy: http://127.0.0.1:18181\n")
	if out, code := explain("net.connect", "localhost:18181"); code != 0 || !strings.Contains(out, "allow rule: packages.proxy 127.0.0.1:18181") {
		t.Errorf("the proxy: exit %d\n%s", code, out)
	}
	if out, code := explain("net.listen", "localhost:18181"); code != 1 {
		t.Errorf("listening on the proxy's port: exit %d\n%s", code, out)
	}
	out, _ := output(t, policyShow, "--policy", file, "--workspace", s.dirs.Workspace, "--resolved")
	for _, want := range []string{"packages.proxy\n  127.0.0.1:18181", "\npackages\n  registry.npmjs.org", "  go        http://127.0.0.1:18181/go "} {
		if !strings.Contains(out, want) {
			t.Errorf("policy show --resolved lacks %q:\n%s", want, out)
		}
	}
}

// docs/package-proxy-plan.md, unit 3: the variables for each ecosystem and
// form of URL.
func TestPackageClientEnv(t *testing.T) {
	s := newSandbox(t)
	gemrc := gemrcFile(s.dirs)
	for _, c := range []struct {
		name, packages string
		want           map[string]string
	}{
		{"a loopback proxy over http", "proxy: http://127.0.0.1:8080", map[string]string{
			"GOPROXY":                               "http://127.0.0.1:8080/go",
			"npm_config_registry":                   "http://127.0.0.1:8080/npm/",
			"pnpm_config_registry":                  "http://127.0.0.1:8080/npm/",
			"YARN_REGISTRY":                         "http://127.0.0.1:8080/npm/",
			"YARN_NPM_REGISTRY_SERVER":              "http://127.0.0.1:8080/npm/",
			"YARN_UNSAFE_HTTP_WHITELIST":            "127.0.0.1",
			"BUN_CONFIG_REGISTRY":                   "http://127.0.0.1:8080/npm/",
			"PIP_INDEX_URL":                         "http://127.0.0.1:8080/pypi/simple/",
			"UV_DEFAULT_INDEX":                      "http://127.0.0.1:8080/pypi/simple/",
			"BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/": "http://127.0.0.1:8080/rubygems",
			"GEMRC":                                 gemrc,
		}},
		{"https with a path", "proxy: https://pkgs.example.com/team/", map[string]string{
			"GOPROXY":                               "https://pkgs.example.com/team/go",
			"npm_config_registry":                   "https://pkgs.example.com/team/npm/",
			"pnpm_config_registry":                  "https://pkgs.example.com/team/npm/",
			"YARN_REGISTRY":                         "https://pkgs.example.com/team/npm/",
			"YARN_NPM_REGISTRY_SERVER":              "https://pkgs.example.com/team/npm/",
			"BUN_CONFIG_REGISTRY":                   "https://pkgs.example.com/team/npm/",
			"PIP_INDEX_URL":                         "https://pkgs.example.com/team/pypi/simple/",
			"UV_DEFAULT_INDEX":                      "https://pkgs.example.com/team/pypi/simple/",
			"BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/": "https://pkgs.example.com/team/rubygems",
			"GEMRC":                                 gemrc,
		}},
		{"http to another machine, one ecosystem each", "registries: {pypi: 'http://10.0.0.5:3141/root/pypi/+simple/', npm: 'http://[::1]:4873', go: 'https://goproxy.example.com'}", map[string]string{
			"GOPROXY":                    "https://goproxy.example.com",
			"npm_config_registry":        "http://[::1]:4873",
			"pnpm_config_registry":       "http://[::1]:4873",
			"YARN_REGISTRY":              "http://[::1]:4873",
			"YARN_NPM_REGISTRY_SERVER":   "http://[::1]:4873",
			"YARN_UNSAFE_HTTP_WHITELIST": "::1",
			"BUN_CONFIG_REGISTRY":        "http://[::1]:4873",
			"PIP_INDEX_URL":              "http://10.0.0.5:3141/root/pypi/+simple/",
			"UV_DEFAULT_INDEX":           "http://10.0.0.5:3141/root/pypi/+simple/",
			"PIP_TRUSTED_HOST":           "10.0.0.5:3141",
		}},
		{"a gem server alone", "registries: {rubygems: 'https://gems.example.com/'}", map[string]string{
			"BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/": "https://gems.example.com",
			"GEMRC":                                 gemrc,
		}},
		{"cargo alone", "registries: {cargo: 'https://crates.example.com/index/'}", map[string]string{}},
	} {
		p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base]\npackages:\n  "+c.packages+"\n"))
		got := policyEnv(p, map[string]string{}, gemrc)
		for _, name := range []string{"PATH", "HOME"} {
			delete(got, name)
		}
		if !maps.Equal(got, c.want) {
			t.Errorf("%s:\ngot  %v\nwant %v", c.name, got, c.want)
		}
		for name := range got {
			if !slices.Contains(policy.ClientVars, name) {
				t.Errorf("%s: %s is missing from policy.ClientVars", c.name, name)
			}
		}
	}
}

// What env.pass brings comes first, the option replaces it, and env.set has
// the last word. Without the option nothing is added.
func TestPackageEnvOrder(t *testing.T) {
	s := newSandbox(t)
	parent := map[string]string{"GOPROXY": "https://proxy.golang.org,direct", "npm_config_registry": "https://registry.npmjs.org/", "PIP_INDEX_URL": "https://pypi.org/simple", "GOFLAGS": "-mod=mod"}
	text := "version: 0\nextends: [base]\nenv:\n  pass: [GO*, npm_config_*, PIP_*]\n  set: {PIP_INDEX_URL: 'http://127.0.0.1:9/simple/'}\n"
	env := policyEnv(s.load(s.write(s.dirs.Tmp+"/without.yaml", text)), parent, gemrcFile(s.dirs))
	if env["GOPROXY"] != parent["GOPROXY"] || env["npm_config_registry"] != parent["npm_config_registry"] || env["GEMRC"] != "" || env["YARN_REGISTRY"] != "" {
		t.Errorf("without the option: %v", env)
	}
	env = policyEnv(s.load(s.write(s.dirs.Tmp+"/with.yaml", text+"packages: {proxy: 'http://127.0.0.1:8080'}\n")), parent, gemrcFile(s.dirs))
	for name, want := range map[string]string{
		"GOPROXY":             "http://127.0.0.1:8080/go",   // the option replaces env.pass
		"npm_config_registry": "http://127.0.0.1:8080/npm/", // the option replaces env.pass
		"PIP_INDEX_URL":       "http://127.0.0.1:9/simple/", // env.set replaces the option
		"GOFLAGS":             "-mod=mod",                   // the option leaves the rest alone
	} {
		if env[name] != want {
			t.Errorf("%s=%q, want %q", name, env[name], want)
		}
	}
}

func TestPackageFiles(t *testing.T) {
	s := newSandbox(t)
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base]\nfilesystem: {read: ['~/.cargo/**']}\npackages: {proxy: 'http://127.0.0.1:8080/'}\n"))
	home := s.dirs.Home
	notes, err := setUpPackages(p, map[string]string{"HOME": home}, s.dirs, true)
	if err != nil || len(notes) != 0 {
		t.Fatalf("%v %v", notes, err)
	}
	gemrc, _ := os.ReadFile(gemrcFile(s.dirs))
	if !strings.Contains(string(gemrc), ":sources:\n- 'http://127.0.0.1:8080/rubygems/'\n") {
		t.Errorf("gemrc:\n%s", gemrc)
	}
	cargo, _ := os.ReadFile(home + "/.cargo/config.toml")
	if !strings.Contains(string(cargo), "[source.crates-io]\nreplace-with = \"asbx-package-proxy\"\n") || !strings.Contains(string(cargo), "registry = \"sparse+http://127.0.0.1:8080/cargo/index/\"\n") {
		t.Errorf("config.toml:\n%s", cargo)
	}

	// asbx writes nothing that is the owner's, and leaves what copy_in brought.
	s.must(os.WriteFile(home+"/.cargo/config.toml", []byte("[net]\n"), 0o600))
	for _, c := range []struct {
		env       map[string]string
		throwaway bool
		want      string
	}{
		{map[string]string{"HOME": home}, false, "in your home (~/.cargo/config.toml), which asbx does not change"},
		{map[string]string{"HOME": home}, true, "came with home.copy_in"},
		{map[string]string{"HOME": home, "CARGO_HOME": s.dirs.Workspace + "/.cargo"}, true, "outside the throwaway home"},
	} {
		notes, err := setUpPackages(p, c.env, s.dirs, c.throwaway)
		if err != nil || len(notes) != 1 || !strings.Contains(notes[0], c.want) {
			t.Errorf("%v %v, want %q", notes, err, c.want)
		}
	}
	if data, _ := os.ReadFile(home + "/.cargo/config.toml"); string(data) != "[net]\n" {
		t.Errorf("config.toml was changed: %s", data)
	}
	if _, err := os.Stat(s.dirs.Workspace + "/.cargo"); err == nil {
		t.Error("asbx wrote outside the throwaway home")
	}
}

// docs/package-proxy-plan.md, unit 4: the line at the start, a proxy that
// cannot be reached, a name that the run's proxy would refuse, and the line at
// the end after a refused registry.
func TestPackageStartLine(t *testing.T) {
	s := newSandbox(t)
	load := func(packages string) *policy.Packages {
		return s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base]\npackages:\n"+packages)).Packages
	}
	fine := func(string) error { return nil }
	nowhere := func(string) ([]netip.Addr, error) { return nil, errors.New("no such host") }
	got := packageStart(load("  proxy: http://127.0.0.1:8080\n"), nil, fine, nowhere)
	if got != "asbx: dependencies only through the package proxy: http://127.0.0.1:8080 for npm, pypi, rubygems, go, cargo; the public registries are closed\n" {
		t.Errorf("start line:\n%s", got)
	}

	// A proxy that refuses connections: a port that was just closed.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	s.must(err)
	closed := l.Addr().String()
	l.Close()
	k := load("  proxy: https://pkgs.example.com\n  registries: {go: 'http://" + closed + "/go', cargo: 'https://pkgs.example.com/cargo/index/'}\n")
	got = packageStart(k, []string{"cargo is not set up: reasons"}, dialCheck, func(host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.168.1.20")}, nil // pkgs.example.com on the local network
	})
	for _, want := range []string{
		"asbx: dependencies only through the package proxy: https://pkgs.example.com for npm, pypi, rubygems; http://" + closed + "/go for go; https://pkgs.example.com/cargo/index/ for cargo; the public registries are closed\n",
		"asbx: cargo is not set up: reasons\n",
		"asbx: the package proxy's name pkgs.example.com leads to this machine or the local network, and the run's proxy refuses such names; write the address in the URL instead\n",
		"asbx: cannot connect to the package proxy at " + closed + " (connect: connection refused); the run goes on",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "\n") != 4 {
		t.Errorf("want 4 lines:\n%s", got)
	}
	got = packageStart(load("  registries: {npm: 'http://localhost:4873/'}\n"), nil, fine, nowhere)
	if !strings.Contains(got, "http://localhost:4873/ for npm; no URL for pypi, so none of its packages can be downloaded; no URL for rubygems") {
		t.Errorf("registries alone:\n%s", got)
	}
	if packageStart(nil, nil, fine, nowhere) != "" {
		t.Error("a line without a package proxy")
	}
}

func TestPackageEndLine(t *testing.T) {
	s := newSandbox(t)
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base, toolchain/node]\npackages:\n  registries: {npm: 'http://127.0.0.1:4873/'}\n"))
	trace := &event.Trace{Header: event.Header{Mode: "enforce", Workspace: s.dirs.Workspace, Home: s.dirs.Home, RealHome: s.dirs.RealHome, Tmp: s.dirs.Tmp, ExitCode: 1}}
	for _, target := range []string{"registry.npmjs.org:443", "registry.npmjs.org:443", "registry.yarnpkg.com:443", "index.crates.io:443", "example.com:443"} {
		trace.Records = append(trace.Records, event.Record{RawOp: event.OpProxyConnect, Arg: target, Verdict: event.Deny, Count: 1, Proc: "proxy"})
	}
	got := denialReport(p, trace, "trace.jsonl", "policy.yaml", nil, "")
	for _, want := range []string{
		"asbx: registry.npmjs.org and registry.yarnpkg.com, the public npm registry, was refused: a client was not pointed at the package proxy. asbx points npm_config_registry (npm), pnpm_config_registry (pnpm), YARN_REGISTRY (Yarn 1), YARN_NPM_REGISTRY_SERVER (Yarn 2 and later), or BUN_CONFIG_REGISTRY at http://127.0.0.1:4873/;",
		"asbx: index.crates.io, the public crates.io registry, was refused: the package proxy has no URL for cargo; add one under packages.registries\n",
		"net.connect registry.npmjs.org:443  by packages registry.npmjs.org at ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "the public") != 2 || strings.Contains(got, "example.com, the public") {
		t.Errorf("a line too many:\n%s", got)
	}
	p = s.load(s.write(s.dirs.Tmp+"/without.yaml", "version: 0\nextends: [base]\n"))
	if got := denialReport(p, trace, "trace.jsonl", "policy.yaml", nil, ""); strings.Contains(got, "the public") {
		t.Errorf("a registry line without a package proxy:\n%s", got)
	}
}

// docs/package-proxy-plan.md, unit 5: generate and suggest propose no rule for
// a registry that the option closes, and name the proxy instead.
func TestPackageProxyGenerateAndSuggest(t *testing.T) {
	s := newSandbox(t)
	trace := &event.Trace{Header: event.Header{Mode: "enforce", Executable: "/usr/bin/curl", Workspace: s.dirs.Workspace, Home: s.dirs.Home, RealHome: s.dirs.RealHome, Tmp: s.dirs.Tmp, ExitCode: 1}}
	for _, r := range []event.Record{
		{RawOp: event.OpProxyConnect, Arg: "registry.npmjs.org:443", Verdict: event.Deny, Count: 1, Proc: "proxy"},
		{RawOp: event.OpProxyConnect, Arg: "pypi.org:443", Verdict: event.Allow, Count: 1, Proc: "proxy"},
		{RawOp: event.OpProxyConnect, Arg: "api.example.com:443", Verdict: event.Allow, Count: 1, Proc: "proxy"},
	} {
		trace.Records = append(trace.Records, r)
	}
	file := s.dirs.Tmp + "/trace.jsonl"
	s.must(trace.WriteFile(file))

	out := s.dirs.Tmp + "/draft"
	if text, code := output(t, policyGenerate, "--extends", "base", "--package-proxy", "http://127.0.0.1:8080", "--out", out, file); code != 0 {
		t.Fatalf("exit %d: %s", code, text)
	}
	draft, _ := os.ReadFile(out + "/policy.yaml")
	review, _ := os.ReadFile(out + "/review.md")
	if !strings.Contains(string(draft), "packages:\n  proxy: 'http://127.0.0.1:8080'\n") || !strings.Contains(string(draft), "api.example.com") ||
		strings.Contains(string(draft), "npmjs") || strings.Contains(string(draft), "pypi.org") {
		t.Errorf("draft:\n%s", draft)
	}
	for _, want := range []string{"## Public registries that the package proxy closes", "registry.npmjs.org:443 (denied): the public npm registry, closed because packages.proxy is set: npm packages come only through http://127.0.0.1:8080/npm/", "pypi.org:443"} {
		if !strings.Contains(string(review), want) {
			t.Errorf("review lacks %q:\n%s", want, review)
		}
	}
	// The draft loads, and lint finds nothing to say about the option.
	if text, code := output(t, policyLint, out+"/policy.yaml"); code != 0 || strings.Contains(text, "plain-http") {
		t.Errorf("lint: exit %d\n%s", code, text)
	}

	policyFile := s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base, toolchain/node]\npackages: {proxy: 'http://127.0.0.1:8080'}\n")
	// The review goes to standard error; what may be pasted, to standard output.
	text, _ := output(t, policySuggest, "--policy", policyFile, file)
	if strings.Contains(text, "npmjs") || strings.Contains(text, "pypi") || !strings.Contains(text, "- api.example.com") {
		t.Errorf("suggest:\n%s", text)
	}
}

// policy usage does not offer a package proxy's allow for removal: it comes
// with the option, which also closes the registries.
func TestPackageProxyUsage(t *testing.T) {
	s := newSandbox(t)
	trace := &event.Trace{Header: event.Header{Mode: "enforce", Workspace: s.dirs.Workspace, Home: s.dirs.Home, RealHome: s.dirs.RealHome, Tmp: s.dirs.Tmp}}
	file := s.dirs.Tmp + "/trace.jsonl"
	s.must(trace.WriteFile(file))
	policyFile := s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base]\nnetwork: {allow: [example.com]}\npackages: {proxy: 'http://127.0.0.1:8080'}\n")
	text, _ := output(t, policyUsage, "--policy", policyFile, file)
	if strings.Contains(text, "packages.proxy") || !strings.Contains(text, "network.allow example.com") {
		t.Errorf("usage:\n%s", text)
	}
}

// A run may write where asbx puts the client files (${tmp} can be reused with
// --tmp), so asbx never writes through a link that a run left there.
func TestPackageFilesIgnoreLinks(t *testing.T) {
	s := newSandbox(t)
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base]\nfilesystem: {read: ['~/**']}\npackages: {proxy: 'http://127.0.0.1:8080/'}\n"))
	victim := s.write(s.dirs.Workspace+"/victim.txt", "the owner's file\n")
	s.must(os.Symlink(victim, gemrcFile(s.dirs)))
	s.must(os.MkdirAll(s.dirs.Home+"/.cargo", 0o700))
	s.must(os.Symlink(victim, s.dirs.Home+"/.cargo/config.toml"))
	env := map[string]string{"HOME": s.dirs.Home, "GEMRC": gemrcFile(s.dirs)}
	notes, err := setUpPackages(p, env, s.dirs, true)
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(victim); string(data) != "the owner's file\n" {
		t.Errorf("a link was followed; the target holds\n%s", data)
	}
	// The gemrc is asbx's: whatever was there is replaced by a file of its own.
	if fi, err := os.Lstat(gemrcFile(s.dirs)); err != nil || !fi.Mode().IsRegular() || env["GEMRC"] == "" {
		t.Errorf("gemrc: %v %v, GEMRC=%q", fi, err, env["GEMRC"])
	}
	// config.toml is left alone, as a file home.copy_in brought would be.
	if fi, err := os.Lstat(s.dirs.Home + "/.cargo/config.toml"); err != nil || fi.Mode()&os.ModeSymlink == 0 || len(notes) != 1 || !strings.Contains(notes[0], "came with home.copy_in") {
		t.Errorf("config.toml: %v %v, notes %q", fi, err, notes)
	}

	// A directory of the run's making where the cargo home should be, linked
	// out of the throwaway home, is not followed either.
	s.must(os.Remove(s.dirs.Home + "/.cargo/config.toml"))
	s.must(os.Remove(s.dirs.Home + "/.cargo"))
	s.must(os.Symlink(s.dirs.Workspace, s.dirs.Home+"/.cargo"))
	notes, err = setUpPackages(p, map[string]string{"HOME": s.dirs.Home}, s.dirs, true)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "cargo is not set up") {
		t.Errorf("%q %v", notes, err)
	}
	if _, err := os.Lstat(s.dirs.Workspace + "/config.toml"); err == nil {
		t.Error("config.toml was written through a linked directory")
	}
}

// A file the run may not read is not written, and the start line says so.
func TestPackageFilesTheRunCannotRead(t *testing.T) {
	s := newSandbox(t)
	// Like the built-in default: a throwaway home the policy does not open.
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base]\nfilesystem: {deny: ['${tmp}/asbx-gemrc']}\npackages: {proxy: 'http://127.0.0.1:8080/'}\n"))
	env := map[string]string{"HOME": s.dirs.Home, "GEMRC": gemrcFile(s.dirs)}
	notes, err := setUpPackages(p, env, s.dirs, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"gem is not set up: the policy does not let the run read ${tmp}/asbx-gemrc (filesystem.deny ${tmp}/asbx-gemrc)",
		"cargo is not set up: the policy does not let the run read ~/.cargo/config.toml (no rule)",
	}
	if !slices.Equal(notes, want) {
		t.Errorf("notes:\n%q\nwant\n%q", notes, want)
	}
	if _, ok := env["GEMRC"]; ok {
		t.Error("GEMRC still names a file that asbx did not write")
	}
	for _, f := range []string{gemrcFile(s.dirs), s.dirs.Home + "/.cargo/config.toml"} {
		if _, err := os.Lstat(f); err == nil {
			t.Errorf("%s was written", f)
		}
	}
}

// Yarn 2 and later ignore HTTPS_PROXY, so for a package proxy on another
// machine they get the run's proxy in variables of their own. On loopback
// they connect directly, and nothing is added.
func TestPackageRunProxyVars(t *testing.T) {
	s := newSandbox(t)
	yarn := []string{"YARN_HTTP_PROXY", "YARN_HTTPS_PROXY"}
	for _, c := range []struct {
		packages string
		want     []string
	}{
		{"proxy: http://127.0.0.1:8080", nil},
		{"proxy: http://localhost:8080", nil},
		{"proxy: 'http://[::1]:8080'", nil},
		{"proxy: https://pkgs.example.com/team/", yarn},
		{"proxy: http://10.0.0.5:4873", yarn},
		{"registries: {npm: 'https://npm.example.com/'}", yarn},
		{"{proxy: http://127.0.0.1:8080, registries: {npm: 'https://npm.example.com/'}}", yarn},
		{"{proxy: https://pkgs.example.com, registries: {npm: 'http://127.0.0.1:4873/'}}", nil},
		{"registries: {go: 'https://goproxy.example.com'}", nil},
	} {
		text := "version: 0\nextends: [base]\npackages:\n  " + c.packages + "\n"
		if strings.HasPrefix(c.packages, "{") {
			text = "version: 0\nextends: [base]\npackages: " + c.packages + "\n"
		}
		p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", text))
		got := p.Packages.RunProxyVars()
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.packages, got, c.want)
		}
		env := runtimeEnv(map[string]string{"YARN_HTTPS_PROXY": "http://elsewhere.example:3128"}, s.dirs, 4321, got...)
		for _, name := range got {
			if env[name] != "http://127.0.0.1:4321" {
				t.Errorf("%s: %s=%q, want the run's proxy", c.packages, name, env[name])
			}
		}
	}
	var none *policy.Packages
	if got := none.RunProxyVars(); got != nil {
		t.Errorf("without packages: %q", got)
	}
}
