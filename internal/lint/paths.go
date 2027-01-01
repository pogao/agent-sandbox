package lint

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// place is somewhere a grant deserves a look. Entries that start with "~"
// apply to every home that holds the owner's files.
type place struct {
	severity Severity
	what     string
	instead  string
	at       []string
}

// shared places hold the data of many unrelated programs or projects. No task
// needs one of them as a whole. Order matters: the first match is reported.
var shared = []place{
	{Error, "the whole disk", "~/go/pkg/mod/**", []string{"/"}},
	{Error, "every home directory", "~/go/pkg/mod/**", []string{"/Users"}},
	{Error, "a whole home directory", "~/go/pkg/mod/**", []string{"~", "/Users/*"}},
	{Error, "a whole mounted disk", "${workspace}/**", []string{"/Volumes", "/Volumes/*"}},
	{Error, "the data of every app, such as mail, messages, and keychains", "~/Library/Application Support/mytool/**", []string{"~/Library"}},
	{Warning, "the settings of every program, some with tokens in them", "~/.config/git/**",
		[]string{"~/.config", "~/Library/Preferences"}},
	{Warning, "the data of every program", "~/.local/share/opencode/**",
		[]string{"~/.local", "~/.local/share", "~/.local/state", "~/Library/Application Support", "~/Library/Containers", "~/Library/Group Containers"}},
	{Warning, "the caches of every program", "~/Library/Caches/mytool/**", []string{"~/Library/Caches", "~/.cache"}},
	{Warning, "your personal files", "~/Documents/project/**",
		policy.Personal},
	{Warning, "the temporary files of every program", "${tmp}/**",
		[]string{"/private/tmp", "/private/var/folders", "/private/var/folders/*/*", "/private/var/folders/*/*/T", "/private/var/folders/*/*/C"}},
}

// laterRun places hold what is started later, outside the sandbox, without
// anybody looking at it first. Shell startup files, launch agents, and
// repository hooks are on the floor instead.
var laterRun = []place{
	{Warning, "programs on your PATH", "Leave out the directory that holds programs, or install into the workspace.",
		[]string{"/opt/homebrew/**", "/usr/local/**", "~/bin/**", "~/.local/bin/**", "~/go/bin/**", "~/.cargo/bin/**", "~/.bun/bin/**", "~/.deno/bin/**",
			"~/.volta/bin/**", "~/.npm-global/**", "~/.nvm/versions/**"}},
	{Warning, "packages and build results that your other projects use", "Extend toolchain/go or toolchain/node, which give the run a store of its own, or point the tool to ${state} with env.set.",
		stores()},
	{Warning, "apps you start", "Do this step outside the sandbox.", []string{"/Applications/**", "~/Applications/**"}},
	{Warning, "git settings, which can name commands to run", "Set what the run needs with GIT_CONFIG_GLOBAL under env.set.",
		[]string{"~/.gitconfig*", "~/.config/git/**"}},
	{Warning, "agent settings, which can define hooks, tools, and servers to start", "Grant only the agent's data directories, or give the run a throwaway home.",
		[]string{"~/.claude.json", "~/.claude/settings*.json", "~/.claude/hooks/**", "~/.claude/plugins/**", "~/.claude/skills/**", "~/.claude/commands/**", "~/.claude/agents/**",
			"~/.config/opencode/**", "~/.codex/config.toml", "~/.gemini/settings.json", "~/.cursor/mcp.json"}},
}

func stores() []string {
	out := []string{"~/Library/Caches/go-build/**", "~/Library/Caches/pip/**", "~/.cache/pip/**", "~/.cache/uv/**"}
	for _, dir := range policy.PackageStores {
		out = append(out, dir+"/**")
	}
	return out
}

// tokenFiles exist to hold credentials, but some tasks need them, so they are
// not on the floor (docs/design.md §7.4).
var tokenFiles = place{Warning, "credentials", "Pass the one token the task needs with env.pass, or do this step outside the sandbox.",
	[]string{"~/.config/gh/**", "~/.npmrc", "~/.pypirc", "~/.cargo/credentials*"}}

// controlSockets act for whoever connects. Entries that start with "/**" are
// known by name; they count only for a rule that names them. All but the last
// group are on the floor as well (policy.ControlSockets), so a rule for them
// never applies; lint still calls it an error, because it says what the
// author meant.
var controlSockets = []place{
	{Error, "a container service, which can mount and change any file of this machine", "Do this step outside the sandbox.",
		[]string{"/**/docker.sock", "/private/var/run/docker.sock", "~/.docker/run/docker.sock", "/**/podman*.sock", "/**/containerd.sock", "~/.colima/**/*.sock", "~/.lima/**/*.sock"}},
	{Error, "a key agent, which signs in to other machines as you", "Do this step outside the sandbox.",
		[]string{"/private/tmp/com.apple.launchd.*/Listeners", "/private/var/run/com.apple.launchd.*/Listeners", "/private/tmp/ssh-*/agent.*",
			"/private/tmp/ssh-*/**", "/private/var/folders/*/*/T/ssh-*/**",
			"~/.ssh/**", "~/Library/Group Containers/*.com.1password/**", "~/.1password/**", "/**/S.gpg-agent*",
			"~/.bitwarden-ssh-agent.sock", "~/Library/Containers/com.bitwarden.desktop/**", "~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/**"}},
	{Error, "a terminal server, which runs commands outside the sandbox", "Do this step outside the sandbox.",
		[]string{"/private/tmp/tmux-*/**", "/private/var/folders/*/*/T/tmux-*/**", "/private/var/folders/*/*/T/zellij-*/**", "~/.local/share/wezterm/**",
			"~/Library/Application Support/rex/**"}},
	{Error, "an editor server, which runs commands outside the sandbox", "Do this step outside the sandbox.",
		[]string{"/private/var/folders/*/*/T/nvim.*/**", "/private/tmp/emacs*/**", "/private/var/folders/*/*/T/emacs*/**",
			"/private/var/folders/*/*/T/vscode-*.sock", "~/Library/Application Support/Code/*.sock"}},
	{Error, "a service that acts for this machine: the VPN, an attached phone, or the display", "Do this step outside the sandbox.",
		[]string{"/private/var/run/tailscaled.socket", "/private/var/run/usbmuxd", "/private/tmp/.X11-unix/**", "/private/tmp/com.apple.launchd.*/*xquartz*"}},
}

// ownGround reports a grant inside the workspace or ${tmp}, where the agent may
// do as it likes. What those directories are is decided per run, not here.
func (l linter) ownGround(pat glob.Pattern) bool {
	return within(pat.Dir(), l.p.Dirs.Workspace) || within(pat.Dir(), l.p.Dirs.Tmp)
}

func (l linter) fileRisk(r policy.Rule) (Finding, bool) {
	if l.ownGround(r.Path) {
		return Finding{}, false
	}
	write := r.Section == "filesystem.write"
	verb := "read"
	if write {
		verb = "read and change"
	}
	if s, all, ok := l.sharedPlace(r.Path); ok {
		msg := fmt.Sprintf("lets the agent %s %s. Name the directory the task needs, such as %s.", verb, s.what, s.instead)
		if !all {
			s.severity = Warning
			msg = fmt.Sprintf("has a wildcard that spans %s. Name the directory the task needs, such as %s.", s.what, s.instead)
		}
		return finding(s.severity, BroadPath, r, msg), true
	}
	if write {
		for _, s := range laterRun {
			if hit := l.reached(r.Path, s.at, true); hit != "" {
				return finding(s.severity, RunsLater, r, fmt.Sprintf("lets the agent change %s (%s). They take effect later, outside the sandbox. %s", s.what, hit, s.instead)), true
			}
		}
	}
	if hit := l.reached(r.Path, tokenFiles.at, false); hit != "" {
		return finding(tokenFiles.severity, Credentials, r, fmt.Sprintf("reaches %s (%s). %s", tokenFiles.what, hit, tokenFiles.instead)), true
	}
	return Finding{}, false
}

// sharedPlace finds the worst shared place a pattern reaches into without
// naming anything there. all is set if the pattern takes the place whole, and
// not only files of some name in it.
func (l linter) sharedPlace(pat glob.Pattern) (found place, all, ok bool) {
	places := shared
	if ws := l.p.Dirs.Workspace; ws != "" {
		places = append(slices.Clone(shared), place{Warning, "every project beside this one", "~/code/other-project/**", []string{path.Dir(ws)}})
	}
	for _, s := range places {
		for _, c := range policy.Places(l.homes, s.at...) {
			for _, root := range instances(c, pat) {
				// Hidden names are a class of their own: "~/.*" spans those.
				for _, child := range []string{canary, "." + canary} {
					if pat.Match(join(root, child, canary, canary)) {
						return s, true, true
					}
					if below, err := glob.Under(join(root, child), "/**"); err == nil && len(overlap(pat, below)) > 0 && !ok {
						found, ok = s, true
					}
				}
			}
		}
	}
	return found, false, ok
}

// instances lists directories that a place stands for: an example, and those
// that the grant spells out.
func instances(c, pat glob.Pattern) []string {
	out := []string{filled(c)}
	for p := filled(pat); !c.Literal() && p != "/"; p = path.Dir(p) {
		if c.Match(p) {
			out = append(out, p)
		}
	}
	return out
}

// reached returns the first of the places that the pattern gives access to and
// no deny protects.
func (l linter) reached(pat glob.Pattern, at []string, write bool) string {
	for _, text := range at {
		for _, c := range policy.Places(l.homes, text) {
			for _, p := range overlap(pat, c) {
				if !l.blocked(p, write) {
					return text
				}
			}
		}
	}
	return ""
}

func (l linter) blocked(p string, write bool) bool {
	denies := l.p.Deny
	if write {
		denies = slices.Concat(denies, l.p.DenyWrite)
	}
	_, floor := policy.OnFloor(l.p.Floor, p, write)
	return floor || slices.ContainsFunc(denies, func(r policy.Rule) bool { return r.Path.Match(p) })
}

func (l linter) socketRisk(r policy.Rule, sock glob.Pattern) (Finding, bool) {
	if l.ownGround(sock) {
		return Finding{}, false
	}
	for _, s := range controlSockets {
		for _, text := range s.at {
			for _, c := range policy.Places(l.homes, text) {
				hit := c.Covers(sock)
				if !strings.HasPrefix(text, "/**") {
					hit = hit || slices.ContainsFunc(overlap(sock, c), func(p string) bool {
						return !slices.ContainsFunc(l.p.NetDeny, func(d policy.Rule) bool { return d.Host.Match("unix:"+p, false) })
					})
				}
				if hit {
					return finding(s.severity, ControlSocket, r, fmt.Sprintf("reaches %s (%s). %s", s.what, text, s.instead)), true
				}
			}
		}
	}
	return Finding{}, false
}

// floorCuts reports whether a floor entry takes something out of a grant that
// the grant's author would expect to get. Entries for every directory, such as
// /**/.env, count only for a grant that names their place: otherwise each
// ${workspace}/** would be reported.
func floorCuts(floor, grant glob.Pattern) bool {
	dir, rest := split(floor)
	if dir != "/" {
		return len(overlap(grant, floor)) > 0
	}
	for i := 2; i <= len(rest); i++ {
		p := join(grant.Dir(), fill(rest[i:])...)
		if floor.Match(p) && grant.Match(p) {
			return true
		}
	}
	return false
}

// short writes an example path the way a policy would.
func (l linter) short(p string) string {
	p = strings.ReplaceAll(p, canary, "x")
	d := l.p.Dirs
	for _, v := range []struct{ dir, name string }{{d.Workspace, "${workspace}"}, {d.Tmp, "${tmp}"}, {d.Home, "~"}} {
		if v.dir != "" && within(p, v.dir) {
			return v.name + p[len(v.dir):]
		}
	}
	return p
}

// within reports whether path is dir or lies below it. No dir holds nothing.
func within(path, dir string) bool {
	path, dir = glob.Fold(path), glob.Fold(dir)
	return dir != "" && (path == dir || strings.HasPrefix(path, dir+"/"))
}

// canary stands for a name nobody chose. Whatever a pattern allows for it, it
// allows for every name.
const canary = "asbx-canary"

// split separates the literal directory of a pattern from the segments after
// it, the first of which holds a wildcard.
func split(p glob.Pattern) (dir string, rest []string) {
	dir = p.Dir()
	text := strings.TrimPrefix(p.String(), strings.TrimSuffix(dir, "/"))
	if text == "" || text == "/" {
		return dir, nil
	}
	return dir, strings.Split(text[1:], "/")
}

// fill turns pattern segments into names they match.
func fill(segs []string) []string {
	out := make([]string, len(segs))
	for i, s := range segs {
		if out[i] = strings.ReplaceAll(s, "*", ""); out[i] == "" {
			out[i] = canary
		}
	}
	return out
}

// filled returns one path that the pattern matches.
func filled(p glob.Pattern) string {
	dir, rest := split(p)
	return join(dir, fill(rest)...)
}

func join(dir string, names ...string) string { return path.Join(append([]string{dir}, names...)...) }

// overlap returns example paths that both patterns match, or nothing if it
// finds none. It tries the end of each pattern below the start of the other,
// and glob has the last word on every candidate.
func overlap(a, b glob.Pattern) []string {
	var out []string
	try := func(p string) {
		if a.Match(p) && b.Match(p) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, x := range [][2]glob.Pattern{{a, b}, {b, a}} {
		dir := x[0].Dir()
		full := filled(x[0])
		_, rest := split(x[1])
		for i := range len(rest) + 1 {
			tail := fill(rest[i:])
			try(join(dir, tail...))
			try(join(full, tail...))
		}
	}
	return out
}
