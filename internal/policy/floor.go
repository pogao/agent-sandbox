package policy

import (
	"cmp"
	"fmt"
	"slices"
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
		// Copies of a home directory, on a backup or another disk, or moved.
		"/**/.ssh/**",
		"/**/.aws/credentials",
		"/**/.gnupg/private-keys-v1.d/**",
		"/**/.kube/config",
		"/**/.netrc",
		"/**/.git-credentials",
		"/**/.docker/config.json",
		"~/Library/Keychains/**",
		// Backups of phones.
		"~/Library/Application Support/MobileSync/**",
		// Database passwords.
		"~/.pgpass",
		"~/.my.cnf",
		"~/.mylogin.cnf",
		// Tokens and keys of cloud and hosting tools.
		"~/.vault-token",
		"~/.terraform.d/credentials.tfrc.json",
		"~/.config/doctl/**",
		"~/Library/Application Support/doctl/**",
		"~/.oci/**",
		"~/.fly/**",
		"~/.pulumi/credentials.json",
		"~/.config/sops/age/**",
		"~/Library/Application Support/sops/age/**",
		"~/.config/rclone/**",
		// Keys of local certificate authorities, which every browser trusts.
		"~/Library/Application Support/mkcert/**",
		"~/.mitmproxy/**",
		// Password managers.
		"~/.password-store/**",
		"~/.config/op/**",
		"~/Library/Application Support/1Password/**",
		"~/Library/Application Support/Bitwarden/**",
		"~/Library/Containers/com.bitwarden.desktop/**",
		"~/Library/Group Containers/*.com.1password/**",
		"~/Library/Group Containers/*.com.agilebits/**", // 1Password 7
		"/**/*.kdbx",
		// Browser profiles, and the cookies and web storage of other apps.
		"~/Library/Application Support/Google/Chrome*/**", // also Beta, Canary, Dev
		"~/Library/Application Support/Chromium/**",
		"~/Library/Application Support/Firefox/**",
		"~/Library/Application Support/BraveSoftware/**",
		"~/Library/Application Support/Microsoft Edge*/**",
		"~/Library/Application Support/Arc/**",
		"~/Library/Application Support/Vivaldi/**",
		"~/Library/Application Support/com.operasoftware.Opera*/**",
		"~/Library/Safari/**",
		"~/Library/Containers/com.apple.Safari/**",
		"~/Library/Cookies/**",
		"~/Library/HTTPStorages/**",
		"~/Library/WebKit/**",
		// Wallets.
		"~/.electrum/**",
		"~/Library/Application Support/Bitcoin/**",
		"~/Library/Application Support/Exodus/**",
		"~/Library/Application Support/Ledger Live/**",
		"~/Library/Ethereum/**",
		"~/.config/solana/**",
		// Shell and tool history.
		"~/.bash_history",
		"~/.bash_sessions/**",
		"~/.zsh_history",
		"~/.zsh_sessions/**",
		"~/.local/share/fish/fish_history*",
		"~/.local/share/atuin/**",
		"~/.python_history",
		"~/.node_repl_history",
		"~/.irb_history",
		"~/.psql_history",
		"~/.mysql_history",
		"~/.sqlite_history",
		"~/.lesshst",
		"~/.viminfo",
		"/**/.env",
		"/**/.env.local", // what git leaves out by convention; .env.production is often committed
		"/**/.env.*.local",
	}

	// Things that run later, outside the sandbox: may be read, never written.
	planted = []string{
		"~/.zshrc", "~/.zshenv", "~/.zprofile", "~/.zlogin", "~/.zlogout",
		"~/.bashrc", "~/.bash_profile", "~/.bash_login", "~/.bash_logout", "~/.profile",
		"~/.config/fish/**",
		"~/Library/LaunchAgents/**",
		// git settings can name programs that git then starts.
		"~/.gitconfig", "~/.config/git/config",
		// "*.git" also covers bare repositories, and "modules" submodules.
		"/**/*.git/hooks/**",
		"/**/*.git/config*",
		"/**/.git/modules/**/hooks/**",
		"/**/.git/modules/**/config*",
		// The directories themselves are listed so that a prepared one cannot
		// be renamed into their place, nor the real one moved aside and edited.
		// A submodule in a nested directory (.git/modules/a/b) is not covered:
		// its own files look just the same, and git must replace those.
		"/**/*.git",
		"/**/.git/modules",
		"/**/.git/modules/*",
	}
)

// ControlSockets act for whoever connects to them: a container service, which
// can mount any file of this machine; a key agent, which signs in to other
// machines as the owner; a terminal or editor server, which runs commands
// outside the sandbox. No policy can connect to them, in either mode. Entries
// starting with "/**" are known by name. A run also adds the sockets that the
// owner's environment names, such as SSH_AUTH_SOCK.
var ControlSockets = []string{
	// Container services, and the virtual machines they run in. Docker names
	// its sockets docker.sock, docker.raw.sock, docker-cli.sock, and so on;
	// Docker Desktop keeps some fifty more in its container.
	"/**/docker*.sock",
	"~/.docker/run/**",
	"~/Library/Containers/com.docker.docker/**",
	"/**/podman*.sock",
	"/**/containerd.sock",
	"~/.colima/**/*.sock",
	"~/.lima/**/*.sock",
	// Key agents.
	"/private/tmp/com.apple.launchd.*/Listeners",
	"/private/var/run/com.apple.launchd.*/Listeners",
	"/private/tmp/ssh-*/**",
	"/private/var/folders/*/*/T/ssh-*/**",
	"~/.ssh/**", // also ssh's shared connections
	"/**/S.gpg-agent*",
	"~/.1password/**",
	"~/Library/Group Containers/*.com.1password/**",
	"~/.bitwarden-ssh-agent.sock",
	"~/Library/Containers/com.bitwarden.desktop/**",
	"~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/**",
	// Terminal servers.
	"/private/tmp/tmux-*/**",
	"/private/var/folders/*/*/T/tmux-*/**",
	"/private/var/folders/*/*/T/zellij-*/**",
	"~/.local/share/wezterm/**",
	"~/Library/Application Support/rex/**",
	// Editor servers.
	"/private/var/folders/*/*/T/nvim.*/**",
	"/private/tmp/emacs*/**",
	"/private/var/folders/*/*/T/emacs*/**",
	"/private/var/folders/*/*/T/vscode-*.sock",
	"~/Library/Application Support/Code/*.sock",
}

// PackageStores hold what package managers downloaded. The managers trust it
// from then on, so what a run writes there may be built into other projects,
// outside the sandbox.
var PackageStores = []string{
	"~/go/pkg", "~/.npm", "~/.bun/install/cache", "~/.cargo/registry", "~/.cargo/git", "~/.gradle/caches", "~/.m2/repository",
	"~/.yarn/berry/cache", "~/Library/pnpm/store",
}

// KeychainServices give access to the login keychain, which holds real tokens
// that some command-line tools can read without a prompt.
var KeychainServices = []string{"com.apple.SecurityServer", "com.apple.securityd.xpc"}

// TrustServices check certificates for a program, outside the sandbox. The
// baseline does not grant them: trustd fetches the addresses named in a
// certificate that it is given, around the proxy, and
// com.apple.TrustEvaluationAgent, which Apple's curl, git, python3, and ruby
// ask when their own check fails, passes the certificate on to trustd (measured
// on macOS 27.2, docs/FINDINGS.md Part 1).
var TrustServices = []string{"com.apple.TrustEvaluationAgent", "com.apple.trustd.agent", "com.apple.trustd"}

// Personal directories hold the owner's own files. A recording does not read
// them, unless the workspace lies there.
var Personal = []string{
	"~/Desktop", "~/Documents", "~/Downloads", "~/Movies", "~/Music", "~/Pictures",
	"~/Library/Calendars", "~/Library/CloudStorage", "~/Library/Mail", "~/Library/Messages", "~/Library/Mobile Documents",
}

// Guard is a group of the built-in guarded list. A guarded place is closed to a
// wildcard: only a rule that names it opens it, and lint warns about that rule
// (docs/policy-reference.md, "The guarded list"). The places are needed now and
// then, so they are not on the floor, but a wide grant should not open them
// without anybody deciding.
type Guard struct {
	What string // what the places hold
	// WriteOnly places may be read; the rest are closed to reads as well.
	WriteOnly bool
	At        []string
}

// Guarded is the guarded list. Entries starting with "~" apply to every home
// directory of the run. No entry may overlap another one unless it lies
// inside it, so that the profile can close the outer one first.
var Guarded = []Guard{
	{What: "credentials", At: []string{
		"~/.config/gh/**", "~/.npmrc", "~/.pypirc", "~/.cargo/credentials*", "~/.gem/credentials", "~/.m2/settings*.xml",
		"~/.gradle/gradle.properties", "~/.docker/**", "~/.yarnrc.yml", "~/.composer/auth.json",
	}},
	// The preset of an agent names its own.
	{What: "the login of an agent", At: []string{
		"~/.claude/.credentials.json", "~/.codex/auth.json", "~/.gemini/oauth_creds.json", "~/.config/github-copilot/**",
		"~/.local/share/opencode/auth.json",
	}},
	{What: "personal files", At: trees(append(slices.Clone(Personal), PersonalData...))},
	{What: "programs on your PATH", WriteOnly: true, At: []string{
		"/opt/homebrew/**", "/usr/local/**", "~/bin/**", "~/.local/bin/**", "~/go/bin/**", "~/.cargo/bin/**", "~/.bun/bin/**", "~/.deno/bin/**",
		"~/.volta/bin/**", "~/.npm-global/**", "~/.nvm/versions/**",
	}},
	{What: "packages and build results that your other projects use", WriteOnly: true, At: append([]string{
		"~/Library/Caches/go-build/**", "~/Library/Caches/pip/**", "~/.cache/pip/**", "~/.cache/uv/**",
	}, trees(PackageStores)...)},
	{What: "apps you start", WriteOnly: true, At: []string{"/Applications/**", "~/Applications/**"}},
	{What: "git settings, which can name commands to run", WriteOnly: true, At: []string{"~/.gitconfig*", "~/.config/git/**"}},
	{What: "agent settings, which can define hooks, tools, and servers to start", WriteOnly: true, At: []string{
		"~/.claude.json", "~/.claude/settings*.json", "~/.claude/hooks/**", "~/.claude/plugins/**", "~/.claude/skills/**", "~/.claude/commands/**",
		"~/.claude/agents/**", "~/.config/opencode/**", "~/.codex/config.toml", "~/.gemini/settings.json", "~/.cursor/mcp.json",
		"~/Library/Application Support/Claude/claude_desktop_config.json", // the servers that the Claude app starts
	}},
	{What: "the startup files of shells, editors, and tools", WriteOnly: true, At: []string{
		"~/.oh-my-zsh/**", "~/.config/zsh/**", "~/.config/nushell/**",
		"~/.vimrc", "~/.vim/**", "~/.config/nvim/**", "~/.emacs", "~/.emacs.d/**", "~/.tmux.conf", "~/.config/tmux/**",
		"~/.curlrc", "~/.wgetrc", "~/.direnvrc", "~/.config/direnv/**", "~/.irbrc", "~/.bundle/config",
		"~/.cargo/config", "~/.cargo/config.toml", "~/.gradle/init.d/**", "~/.gradle/init.gradle*", "~/.config/pip/**", "~/.pip/pip.conf",
		// Python runs every .pth file in the user's site-packages when it starts.
		"~/Library/Python/**", "~/.local/lib/python*/site-packages/**",
	}},
	{What: "settings and add-ons that macOS and apps load", WriteOnly: true, At: []string{
		"~/Library/Preferences/**", "~/Library/Application Scripts/**", "~/Library/Scripts/**", "~/Library/Services/**",
		"~/Library/QuickLook/**", "~/Library/Input Methods/**", "~/Library/Application Support/iTerm2/**", "~/.hammerspoon/**",
		"~/.config/karabiner/**", "~/Library/Application Support/Code/User/**", "~/.vscode/extensions/**",
	}},
}

// trees turns directories into patterns for everything below them.
func trees(list []string) []string {
	out := make([]string, len(list))
	for i, d := range list {
		out[i] = d + "/**"
	}
	return out
}

// PersonalData holds more of the owner's data. Like Personal, a recording does
// not read it, and under a policy it is guarded.
var PersonalData = []string{
	"~/Library/Containers", "~/Library/Group Containers", // notes, attachments, and the data of sandboxed apps
	"~/Library/Application Support/AddressBook", "~/Library/Application Support/CallHistoryDB",
	"~/Library/Application Support/Knowledge", // what was used when
	"~/Library/Accounts", "~/Library/IdentityServices",
	"~/Library/Reminders", "~/Library/Photos", "~/Library/HomeKit", "~/Library/Biome", "~/Library/Metadata/CoreSpotlight",
	"~/Library/Application Support/Slack", "~/Library/Application Support/discord", "~/Library/Application Support/Signal",
	"~/Library/Application Support/zoom.us",
	"~/.Trash", "~/Library/Logs", "~/Library/Saved Application State",
	"/Volumes", "/Users/Shared",
}

// Shared places hold the data of many programs or projects. A workspace may
// lie inside one, but may not be one or hold one. lint warns about rules that
// reach into them.
var Shared = append([]string{
	"/", "/Users", "/Users/*", "~", "/Volumes", "/Volumes/*",
	"~/Library", "~/Library/Preferences", "~/Library/Application Support", "~/Library/Containers", "~/Library/Group Containers", "~/Library/Caches",
	"~/.config", "~/.local", "~/.local/share", "~/.local/state", "~/.cache",
	"/private/tmp", "/private/var/folders", "/private/var/folders/*/*", "/private/var/folders/*/*/T", "/private/var/folders/*/*/C",
}, Personal...)

// checkWorkspace refuses a workspace that is, or holds, a place on the floor,
// on the guarded list, or a shared one. A run may write everything in its workspace.
func checkWorkspace(d Dirs, fl, guard []FloorRule) error {
	if d.Workspace == "" {
		return nil
	}
	ws := glob.NewPath(d.Workspace)
	holds := func(pat glob.Pattern) bool {
		return within(pat.Dir(), d.Workspace) || pat.MatchPath(ws)
	}
	for _, f := range fl {
		if f.Path.Dir() != "/" && holds(f.Path) { // not those that apply everywhere, such as /**/.env
			return fmt.Errorf("workspace %s is or holds %s, which is on the built-in sensitive list; run from a project directory instead", d.Workspace, f.Text)
		}
	}
	// A workspace may lie inside a guarded place: ${workspace}/** names it.
	for _, g := range guard {
		if within(g.Path.Dir(), d.Workspace) {
			return fmt.Errorf("workspace %s is or holds %s, which is on the built-in guarded list (%s); run from a project directory instead", d.Workspace, g.Text, g.What)
		}
	}
	for _, pat := range Places(homesOf(d), Shared...) {
		if holds(pat) {
			return fmt.Errorf("workspace %s is or holds %s, which holds the data of many programs or projects; run from a project directory instead", d.Workspace, pat)
		}
	}
	return nil
}

func homesOf(d Dirs) []string {
	if d.RealHome != d.Home {
		return []string{d.Home, d.RealHome}
	}
	return []string{d.Home}
}

// Floor resolves the sensitive list for a run. The entries for "~" cover both
// the run's home and the account's real one.
func Floor(d Dirs, canon func(string) (string, []string)) []FloorRule {
	rules, _ := floor(d, canon)
	return rules
}

// floor also returns the symlinks that lead to entries of the list.
func floor(d Dirs, canon func(string) (string, []string)) (out []FloorRule, links []Rule) {
	if canon == nil {
		canon = func(p string) (string, []string) { return p, nil }
	}
	homes := homesOf(d)
	add := func(list []string, writeOnly bool, what string) {
		for _, text := range list {
			for _, pat := range Places(homes, text) {
				rule := Rule{Section: "floor", Text: text, Origin: Origin{File: "built-in sensitive list"}}
				real, chain := canonPattern(pat, canon)
				rule.Path = real
				out = append(out, FloorRule{Rule: rule, WriteOnly: writeOnly, What: what})
				links = append(links, rule.at(chain...)...)
			}
		}
	}
	add(sensitive, false, "")
	add(planted, true, "")
	// The sign-in that asbx keeps for Codex is on the list too, so that
	// observe, suggest and generate leave it alone. Only a run given
	// --allow-paid-models moves it to the guarded list (OpenCodexLogin).
	add([]string{CodexLoginPattern}, false, CodexLoginWhat)
	return out, links
}

// guarded resolves the guarded list for a run, each place after every place
// that holds it. The entries for "~" cover both homes.
func guarded(d Dirs, canon func(string) (string, []string)) (out []FloorRule, links []Rule) {
	for _, g := range Guarded {
		for _, text := range g.At {
			for _, pat := range Places(homesOf(d), text) {
				if holdsHome(d, pat) { // such as /Volumes, for a home on another disk
					continue
				}
				rule := Rule{Section: "guarded", Text: text, Origin: Origin{File: "built-in guarded list"}}
				real, chain := canonPattern(pat, canon)
				rule.Path = real
				out = append(out, FloorRule{Rule: rule, WriteOnly: g.WriteOnly, What: g.What})
				links = append(links, rule.at(chain...)...)
			}
		}
	}
	return sortGuarded(out), links
}

// sortGuarded puts each place after every place that holds it: Seatbelt lets
// the last rule win, so a place that lies inside another one must be closed
// after it. Entries either hold each other or do not meet.
func sortGuarded(out []FloorRule) []FloorRule {
	depth := func(f FloorRule) int {
		n := 0
		for _, o := range out {
			if o.Path.String() != f.Path.String() && o.Path.Covers(f.Path) {
				n++
			}
		}
		return n
	}
	slices.SortStableFunc(out, func(a, b FloorRule) int { return cmp.Compare(depth(a), depth(b)) })
	return out
}

// holdsHome reports whether a place holds one of the run's home directories.
func holdsHome(d Dirs, pat glob.Pattern) bool {
	for _, home := range homesOf(d) {
		if pat.Match(home) {
			return true
		}
	}
	return false
}

// Names reports whether a grant opens a guarded place: everything it covers
// lies at or below the place. A wildcard that spans the place does not name it.
// In a run with a throwaway home, a rule that cannot reach the real home opens
// no place that comes near it.
func (p *Policy) Names(r Rule, g FloorRule) bool {
	if !below(g.Path).Covers(r.Path) {
		return false
	}
	if h := p.HiddenHome; h != nil && !r.ReachesHiddenHome() {
		dir, hidden := r.Path.Dir(), h.Path.Dir()
		return !within(dir, hidden) && !within(hidden, dir)
	}
	return true
}

// below returns a pattern for a place and everything below it.
func below(p glob.Pattern) glob.Pattern {
	if strings.HasSuffix(p.String(), "/**") {
		return p
	}
	q, err := glob.Parse(p.String() + "/**")
	if err != nil {
		return p
	}
	return q
}

// Places reads entries of a built-in list. One that starts with "~" stands for a
// place in each of the homes.
func Places(homes []string, entries ...string) []glob.Pattern {
	var out []glob.Pattern
	for _, text := range entries {
		bases, rest := []string{"/"}, text
		if r, ok := strings.CutPrefix(text, "~"); ok {
			bases, rest = homes, r
		}
		for _, base := range bases {
			if base == "" {
				continue
			}
			pat, err := glob.Under(base, rest)
			if err != nil {
				panic("built-in place " + text + ": " + err.Error())
			}
			out = append(out, pat)
		}
	}
	return out
}

// OnFloor returns the floor rule that covers a path for the given access.
func OnFloor(floor []FloorRule, path string, write bool) (FloorRule, bool) {
	return firstFloor(floor, glob.NewPath(path), write)
}

func firstFloor(floor []FloorRule, path glob.Path, write bool) (FloorRule, bool) {
	for i := range floor {
		if (write || !floor[i].WriteOnly) && floor[i].Path.MatchPath(path) {
			return floor[i], true
		}
	}
	return FloorRule{}, false
}
