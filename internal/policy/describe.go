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
	line("Files you may read as well: %s", texts(ownRules(p.Read), "only system files"))
	if deny := texts(p.Deny, ""); deny != "" {
		line("Never accessible: %s", deny)
	}
	if deny := texts(p.DenyWrite, ""); deny != "" {
		line("Readable, but never to be changed: %s", deny)
	}
	line("Always blocked, whatever the task: SSH keys, cloud and git credentials, browser and password-manager data, shell history, and .env files; also changing shell startup files, launch agents, git hooks, and git config (so git init, git clone, and git config fail).")
	line("Network hosts you may reach: %s. Everything else is blocked, including direct connections that ignore the HTTP proxy settings.", texts(p.NetAllow, "none"))
	if !p.ExecDefaultAllow {
		line("Programs you may run: %s", texts(p.ExecAllow, "none"))
	} else if deny := texts(p.ExecDeny, ""); deny != "" {
		line("Programs you may not run: %s", deny)
	}
	line("Temporary files belong in $TMPDIR, not /tmp.")
	return b.String()
}

// ownRules drops rules that came from the base preset, which only describe the
// operating system.
func ownRules(rules []Rule) []Rule {
	return slices.DeleteFunc(slices.Clone(rules), func(r Rule) bool { return r.Origin.File == "preset:base" })
}

func ofState(r Rule) bool { return strings.HasPrefix(r.Text, "${state}") }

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
