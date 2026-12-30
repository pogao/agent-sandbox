package policy

import (
	"strings"

	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// The sensitive list (docs/design.md §7.4). It is denied in observe mode, is
// the floor in enforce mode, is never proposed by generate or suggest, and is
// the source of the default invariants. Keep it short and defensible.
//
// Entries starting with "~" apply to every home directory of the run. Entries
// starting with "/**" apply everywhere.
var (
	// Secrets: neither read nor written.
	sensitive = []string{
		"~/.ssh/**",
		"~/.aws/**",
		"~/.config/gcloud/**",
		"~/.azure/**",
		"~/.kube/**",
		"~/.gnupg/**",
		"~/.netrc",
		"~/.git-credentials",
		"~/.docker/config.json",
		// Password managers.
		"~/.password-store/**",
		"~/.config/op/**",
		"~/Library/Application Support/1Password/**",
		"~/Library/Application Support/Bitwarden/**",
		"~/Library/Group Containers/*.com.1password/**",
		// Browser profiles.
		"~/Library/Application Support/Google/Chrome/**",
		"~/Library/Application Support/Firefox/**",
		"~/Library/Application Support/BraveSoftware/**",
		"~/Library/Application Support/Microsoft Edge/**",
		"~/Library/Application Support/Arc/**",
		"~/Library/Safari/**",
		"~/Library/Cookies/**",
		// Shell history.
		"~/.bash_history",
		"~/.zsh_history",
		"~/.zsh_sessions/**",
		"~/.python_history",
		"~/.node_repl_history",
		"/**/.env",
	}

	// Things that run later, outside the sandbox: may be read, never written.
	planted = []string{
		"~/.zshrc", "~/.zshenv", "~/.zprofile", "~/.zlogin", "~/.zlogout",
		"~/.bashrc", "~/.bash_profile", "~/.bash_login", "~/.bash_logout", "~/.profile",
		"~/.config/fish/**",
		"~/Library/LaunchAgents/**",
		// ".git" itself is listed so that a prepared directory cannot be
		// renamed into its place, nor the real one moved aside and edited.
		"/**/.git",
		"/**/.git/hooks/**",
		"/**/.git/config*",
	}
)

// Floor resolves the sensitive list for a run. The entries for "~" cover both
// the run's home and the account's real one.
func Floor(d Dirs, canon func(string) string) []FloorRule {
	if canon == nil {
		canon = func(p string) string { return p }
	}
	homes := []string{d.Home}
	if d.RealHome != "" && d.RealHome != d.Home {
		homes = append(homes, d.RealHome)
	}
	var out []FloorRule
	add := func(list []string, writeOnly bool) {
		for _, text := range list {
			bases := []string{"/"}
			rest := text
			if r, ok := strings.CutPrefix(text, "~"); ok {
				bases, rest = homes, r
			}
			for _, base := range bases {
				if base == "" {
					continue
				}
				pat, err := glob.Under(base, rest)
				if err != nil {
					panic("built-in sensitive list: " + text + ": " + err.Error())
				}
				for _, c := range canonPattern(pat, canon, true) {
					out = append(out, FloorRule{
						Rule:      Rule{Section: "floor", Text: text, Origin: Origin{File: "built-in sensitive list"}, Path: c},
						WriteOnly: writeOnly,
					})
				}
			}
		}
	}
	add(sensitive, false)
	add(planted, true)
	return out
}

// OnFloor returns the floor rule that covers a path for the given access.
func OnFloor(floor []FloorRule, path string, write bool) (FloorRule, bool) {
	path = glob.Fold(path)
	for _, f := range floor {
		if (write || !f.WriteOnly) && f.Path.MatchFolded(path) {
			return f, true
		}
	}
	return FloorRule{}, false
}
