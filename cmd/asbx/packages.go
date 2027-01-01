package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/netproxy"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// The clients of a package proxy (docs/package-proxy-plan.md). The network
// rule is the guarantee; this is the convenience. A client left alone asks
// its public registry and is refused.

// gemrcFile is where asbx writes the file that GEMRC names: the run's own
// temporary directory, which base opens and which goes when the run ends.
func gemrcFile(dirs policy.Dirs) string { return filepath.Join(dirs.Tmp, "asbx-gemrc") }

// setUpPackages writes the files that gem and cargo read, once env holds the
// run's variables. It returns what it could not set up, for the start line.
func setUpPackages(k *policy.Packages, env map[string]string, dirs policy.Dirs, throwaway bool) ([]string, error) {
	if k == nil {
		return nil, nil
	}
	if u := k.URL("rubygems"); u != "" {
		text := fmt.Sprintf("# Written by asbx for one run: gems come only through the package proxy.\n---\n:sources:\n- '%s/'\n", strings.TrimRight(u, "/"))
		if err := os.WriteFile(gemrcFile(dirs), []byte(text), 0o644); err != nil {
			return nil, err
		}
	}
	u := k.URL("cargo")
	if u == "" {
		return nil, nil
	}
	cargoHome := env["CARGO_HOME"]
	if cargoHome == "" {
		cargoHome = filepath.Join(env["HOME"], ".cargo")
	}
	file := filepath.Join(cargoHome, "config.toml")
	switch {
	case !throwaway:
		return []string{"cargo is not set up: its file is in your home (" + tilde(dirs, file) + "), which asbx does not change; docs/policy-reference.md shows the lines to add"}, nil
	case !within(canon(cargoHome), dirs.Home):
		return []string{"cargo is not set up: CARGO_HOME is " + cargoHome + ", outside the throwaway home"}, nil
	}
	if _, err := os.Lstat(file); !errors.Is(err, fs.ErrNotExist) {
		return []string{"cargo is not set up: " + tilde(dirs, file) + " came with home.copy_in, and asbx leaves it as it is"}, nil
	}
	text := fmt.Sprintf("# Written by asbx for one run with a throwaway home: crates come only through the package proxy.\n[source.crates-io]\nreplace-with = \"asbx-package-proxy\"\n\n[source.asbx-package-proxy]\nregistry = \"sparse+%s\"\n", u)
	if err := os.MkdirAll(cargoHome, 0o700); err != nil {
		return nil, err
	}
	return nil, os.WriteFile(file, []byte(text), 0o600)
}

func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, dir+"/")
}

// clientSettings names what points the clients of each ecosystem at the
// proxy, for the line at the end of a run.
var clientSettings = map[string]string{
	"go":       "GOPROXY",
	"npm":      "npm_config_registry (npm, pnpm), YARN_REGISTRY (Yarn 1), YARN_NPM_REGISTRY_SERVER (Yarn 2 and later), or BUN_CONFIG_REGISTRY",
	"pypi":     "PIP_INDEX_URL (pip) or UV_DEFAULT_INDEX (uv); Poetry takes its sources from pyproject.toml",
	"rubygems": "GEMRC (gem) or BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/ (Bundler)",
	"cargo":    "the source replacement of crates-io in $CARGO_HOME/config.toml",
}

// packageStart is what asbx says before a run with a package proxy: where
// dependencies come from, what it could not set up, and a proxy that the run
// will not reach. A run may need no packages, so none of this stops it.
func packageStart(k *policy.Packages, notSetUp []string, reach func(target string) error, lookup func(host string) ([]netip.Addr, error)) string {
	if k == nil {
		return ""
	}
	var from []string
	var groups []string // URL, then the ecosystems that use it
	uses := map[string][]string{}
	for _, eco := range policy.Ecosystems {
		base := k.URL(eco.Name)
		switch {
		case base == "":
			from = append(from, "no URL for "+eco.Name+", so none of its packages can be downloaded")
			continue
		case k.Key(eco.Name) == "packages.proxy":
			base = k.Proxy.Value
		}
		if _, ok := uses[base]; !ok {
			groups = append(groups, base)
		}
		uses[base] = append(uses[base], eco.Name)
	}
	for i, base := range groups {
		groups[i] = base + " for " + strings.Join(uses[base], ", ")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "asbx: dependencies only through the package proxy: %s; the public registries are closed\n", strings.Join(append(groups, from...), "; "))
	for _, n := range notSetUp {
		fmt.Fprintf(&b, "asbx: %s\n", n)
	}
	for _, target := range k.Hosts() {
		host, _, _ := net.SplitHostPort(target)
		if _, err := netip.ParseAddr(host); err != nil && host != "localhost" {
			addrs, _ := lookup(host)
			if slices.ContainsFunc(addrs, netproxy.IsLocal) {
				fmt.Fprintf(&b, "asbx: the package proxy's name %s leads to this machine or the local network, and the run's proxy refuses such names; write the address in the URL instead\n", host)
				continue
			}
		}
		if err := reach(target); err != nil {
			fmt.Fprintf(&b, "asbx: cannot connect to the package proxy at %s (%v); the run goes on, but it can download nothing until the proxy answers\n", target, err)
		}
	}
	return b.String()
}

// dialCheck connects to a proxy from outside the sandbox.
func dialCheck(target string) error {
	c, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) {
			err = op.Err
		}
		return err
	}
	return c.Close()
}

// lookupHost resolves a name as the run's proxy would.
func lookupHost(host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// registryLines say, once for each ecosystem, that a client asked a public
// registry that the package proxy closed, and what would point it at the
// proxy.
func registryLines(p *policy.Policy, events []event.Event) []string {
	if p.Packages == nil {
		return nil
	}
	refused := map[string][]string{}
	for _, e := range events {
		if e.Verdict != event.Deny || e.Kind != event.NetConnect {
			continue
		}
		d := policy.Decide(p, e)
		host, _, _ := net.SplitHostPort(e.Target)
		eco, known := policy.EcosystemOf(host)
		if d.Reason != policy.ByDeny || !strings.HasPrefix(d.Rule, policy.RegistrySection+" ") || !known || slices.Contains(refused[eco.Name], host) {
			continue
		}
		refused[eco.Name] = append(refused[eco.Name], host)
	}
	var lines []string
	for _, eco := range policy.Ecosystems {
		hosts := refused[eco.Name]
		if len(hosts) == 0 {
			continue
		}
		slices.Sort(hosts)
		what := fmt.Sprintf("%s, the public %s, was refused: ", strings.Join(hosts, " and "), eco.What)
		if u := p.Packages.URL(eco.Name); u != "" {
			what += fmt.Sprintf("a client was not pointed at the package proxy. asbx points %s at %s; env.set or the project's own settings may have replaced it", clientSettings[eco.Name], u)
		} else {
			what += fmt.Sprintf("the package proxy has no URL for %s; add one under packages.registries", eco.Name)
		}
		lines = append(lines, what)
	}
	return lines
}
