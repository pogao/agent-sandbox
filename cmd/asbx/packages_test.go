package main

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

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
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base]\npackages: {proxy: 'http://127.0.0.1:8080/'}\n"))
	home := s.dirs.Home
	notes, err := setUpPackages(p.Packages, map[string]string{"HOME": home}, s.dirs, true)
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
		notes, err := setUpPackages(p.Packages, c.env, s.dirs, c.throwaway)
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
