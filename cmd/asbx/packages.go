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
	"syscall"
	"time"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/netproxy"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// The clients of a package proxy (docs/policy-reference.md, packages.proxy). The network
// rule is the guarantee; this is the convenience. A client left alone asks
// its public registry and is refused.

// gemrcFile is where asbx writes the file that GEMRC names: the run's own
// temporary directory, which base opens and which goes when the run ends.
func gemrcFile(dirs policy.Dirs) string { return filepath.Join(dirs.Tmp, "asbx-gemrc") }

// setUpPackages writes the files that gem and cargo read, once env holds the
// run's variables, and before the run starts. It returns what it could not set
// up, for the start line. A run may write where these files go (${tmp} can
// be reused with --tmp), so asbx never follows a link there and never writes
// into a file it did not create itself. A file the run may not read is not
// written; the network rule does not depend on either file.
func setUpPackages(p *policy.Policy, env map[string]string, dirs policy.Dirs, throwaway bool) ([]string, error) {
	k := p.Packages
	if k == nil {
		return nil, nil
	}
	var notes []string
	readable := func(file string) error {
		d := policy.Decide(p, event.Event{Kind: event.FSRead, RawOp: "file-read-data", Target: file})
		if d.Allow {
			return nil
		}
		why := d.Rule
		if why == "" {
			why = string(d.Reason)
		}
		return fmt.Errorf("the policy does not let the run read %s (%s)", tilde(dirs, file), why)
	}
	if u := k.URL("rubygems"); u != "" {
		file := gemrcFile(dirs)
		text := fmt.Sprintf("# Written by asbx for one run: gems come only through the package proxy.\n---\n:sources:\n- '%s/'\n", strings.TrimRight(u, "/"))
		err := readable(file)
		if err == nil {
			err = createFresh(dirs.Tmp, filepath.Base(file), text, 0o644, true)
		}
		if err != nil {
			notes = append(notes, "gem is not set up: "+err.Error())
			if env["GEMRC"] == file { // whatever lies there now is not asbx's
				delete(env, "GEMRC")
			}
		}
	}
	u := k.URL("cargo")
	if u == "" {
		return notes, nil
	}
	cargoHome := env["CARGO_HOME"]
	if cargoHome == "" {
		cargoHome = filepath.Join(env["HOME"], ".cargo")
	}
	cargoHome = canon(cargoHome)
	file := filepath.Join(cargoHome, "config.toml")
	if !throwaway {
		return append(notes, "cargo is not set up: its file is in your home ("+tilde(dirs, file)+"), which asbx does not change; docs/policy-reference.md shows the lines to add"), nil
	}
	rel, err := filepath.Rel(dirs.Home, file)
	if err != nil || !within(cargoHome, dirs.Home) {
		return append(notes, "cargo is not set up: CARGO_HOME is "+cargoHome+", outside the throwaway home"), nil
	}
	if err := readable(file); err != nil {
		return append(notes, "cargo is not set up: "+err.Error()), nil
	}
	text := fmt.Sprintf("# Written by asbx for one run with a throwaway home: crates come only through the package proxy.\n[source.crates-io]\nreplace-with = \"asbx-package-proxy\"\n\n[source.asbx-package-proxy]\nregistry = \"sparse+%s\"\n", u)
	switch err := createFresh(dirs.Home, rel, text, 0o600, false); {
	case errors.Is(err, fs.ErrExist):
		notes = append(notes, "cargo is not set up: "+tilde(dirs, file)+" came with home.copy_in, and asbx leaves it as it is")
	case err != nil:
		notes = append(notes, "cargo is not set up: "+err.Error())
	}
	return notes, nil
}

// createFresh creates name below dir, and the directories on the way, without
// following a link out of dir or at name itself. With replace, whatever lies
// at name is removed first; without, an entry there is left alone and the
// error is fs.ErrExist. Either way the file is created only if nothing took
// its place in the meantime, so asbx writes only into a file it made.
func createFresh(dir, name, text string, perm os.FileMode, replace bool) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if sub := filepath.Dir(name); sub != "." {
		if err := root.MkdirAll(sub, 0o700); err != nil {
			return err
		}
	}
	if replace {
		if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}

func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, dir+"/")
}

// clientSettings names what points the clients of each ecosystem at the
// proxy, for the line at the end of a run.
var clientSettings = map[string]string{
	"go":       "GOPROXY",
	"npm":      "npm_config_registry (npm), pnpm_config_registry (pnpm), YARN_REGISTRY (Yarn 1), YARN_NPM_REGISTRY_SERVER (Yarn 2 and later), or BUN_CONFIG_REGISTRY",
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
