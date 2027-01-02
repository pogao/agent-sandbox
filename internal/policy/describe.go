package policy

import (
	"fmt"
	"slices"
	"strings"
)

// Describe states the policy in plain words, short enough for an agent's
// instruction file.
func Describe(p *Policy) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("You are running inside a sandbox. The operating system enforces these rules, so a blocked action fails with \"Operation not permitted\" however it is attempted. Do not retry a blocked action or look for a way around it: use an allowed path, or say what you could not do.")
	line("")
	line("Files you may change: %s", texts(p.Write, "nothing"))
	if slices.ContainsFunc(p.Write, ofState) {
		line("Package and build caches are private to this sandbox. Leave the variables alone that point to them, such as GOCACHE.")
	}
	line("Files you may read as well: %s", texts(p.Read, "only system files"))
	if deny := texts(p.Deny, ""); deny != "" {
		line("Never accessible: %s", deny)
	}
	if deny := texts(p.DenyWrite, ""); deny != "" {
		line("Readable, but never to be changed: %s", deny)
	}
	if guard := texts(p.GuardWrite, ""); guard != "" {
		line("Readable, but not to be changed unless listed above by name, because other programs act on them by themselves: %s", guard)
	}
	if watch := texts(p.Watch, ""); watch != "" {
		line("Changes to these are reported to the owner when the run ends, because other programs act on them later: %s", watch)
	}
	line("Always blocked, whatever the task: SSH keys, cloud and git credentials, browser and password-manager data, shell history, and .env files; also changing shell startup files, launch agents, git hooks, and git config (so git init, git clone, and git config fail).")
	line("Network hosts you may reach: %s. Everything else is blocked, including direct connections that ignore the HTTP proxy settings. A TLS connection must name the host it was opened to.", texts(p.NetAllow, "none"))
	if notTLS := texts(p.NotTLS, ""); notTLS != "" {
		line("These hosts may carry something other than TLS on port 443: %s", notTLS)
	}
	if ech := texts(p.EncryptedHello, ""); ech != "" {
		line("These hosts may get an encrypted client hello, whose real server name asbx cannot see: %s", ech)
	}
	if k := p.Packages; k != nil {
		var urls []string
		for _, eco := range Ecosystems {
			if u := k.URL(eco.Name); u != "" {
				urls = append(urls, eco.Name+" "+u)
			}
		}
		line("Dependencies come only through a package proxy, which holds back new and known-bad releases: %s. The public registries are blocked, and the package managers are set up for the proxy; leave their registry settings alone. If the proxy refuses a release, pick another version or say what you could not install.", strings.Join(urls, ", "))
	}
	if !p.ExecDefaultAllow {
		line("Programs you may run: %s", texts(p.ExecAllow, "none"))
	} else if deny := texts(p.ExecDeny, ""); deny != "" {
		line("Programs you may not run: %s", deny)
	}
	line("Temporary files belong in $TMPDIR, not /tmp.")
	return b.String()
}

func ofState(r Rule) bool { return strings.HasPrefix(r.Text, "${state}") }

// texts lists rules as written, without those of the base preset, which only
// describe the operating system.
func texts(rules []Rule, none string) string {
	var out []string
	for _, r := range rules {
		if r.Origin.File != "preset:base" && !ofState(r) && !slices.Contains(out, r.Text) {
			out = append(out, r.Text)
		}
	}
	if len(out) == 0 {
		return none
	}
	return strings.Join(out, ", ")
}
