package main

import (
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/pogao/agent-sandbox/internal/backend/seatbelt"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// guard adds to a policy what depends on the run and on the files that are
// there, so that no pattern of the sensitive list can say it.
func guard(p *policy.Policy, out string) error {
	record, err := glob.Under(out, "/**")
	if err != nil {
		return err
	}
	p.Protect(policy.Rule{Section: "run output", Text: out, Path: record})

	if exe, err := os.Executable(); err == nil {
		exe = canon(exe)
		if at, err := glob.Under(exe, ""); err == nil {
			p.Protect(policy.Rule{Section: "program", Text: exe, Path: at})
		}
	}

	ws := p.Dirs.Workspace
	if err := guardWorktree(p, ws); err != nil {
		return err
	}
	if hooks := hooksDir(ws); hooks != "" {
		if strings.HasPrefix(strings.ToLower(ws+"/"), strings.ToLower(strings.TrimSuffix(hooks, "/")+"/")) { // macOS ignores case
			return fmt.Errorf("git takes hooks from %s, which holds the workspace, so a run could plant one; point core.hooksPath at a directory inside the project", hooks)
		}
		if at, err := glob.Under(hooks, "/**"); err == nil {
			p.Protect(policy.Rule{Section: "hooks", Text: hooks, Origin: policy.Origin{File: "core.hooksPath"}, Path: at})
		}
	}
	for _, dir := range submodules(ws + "/.git/modules") {
		if at, err := glob.Under(dir, ""); err == nil {
			p.Protect(policy.Rule{Section: "submodule", Text: dir, Path: at})
		}
	}
	for _, link := range envLinks(ws) {
		if f, secret := policy.OnFloor(p.Floor, link, false); secret {
			if at, err := glob.Under(canon(link), ""); err == nil {
				f.Path = at
				p.Hide(f.Rule)
			}
		}
	}
	for _, name := range handleVariables {
		path := socketPath(name, os.Getenv(name))
		if path == "" {
			continue
		}
		at, err := glob.Under(canon(path), "")
		if err != nil {
			return fmt.Errorf("%s names a socket that cannot be denied by name (%w); unset it for the run", name, err)
		}
		p.HideSocket(policy.Rule{Section: "floor", Text: path, Origin: policy.Origin{File: "the value of " + name}, Path: at})
	}
	// base may write /dev/ttys*, for the run's own terminal and those it makes.
	terminals, err := seatbelt.OtherTerminals()
	if err != nil {
		return fmt.Errorf("listing the terminals of other windows: %w", err)
	}
	for _, tty := range terminals {
		at, err := glob.Under(tty, "")
		if err != nil {
			return err
		}
		p.Hide(policy.Rule{Section: "terminal", Text: tty, Origin: policy.Origin{File: "another window's terminal"}, Path: at})
	}
	return nil
}

// handleVariables name control sockets of the owner's session: a key agent, a
// container service, a terminal or editor server. They are not passed to the
// run, but the sockets stay where they are.
var handleVariables = []string{"SSH_AUTH_SOCK", "DOCKER_HOST", "TMUX", "NVIM", "NVIM_LISTEN_ADDRESS", "KITTY_LISTEN_ON",
	"VSCODE_IPC_HOOK_CLI", "VSCODE_GIT_IPC_HANDLE", "REX_SERVER", "WEZTERM_UNIX_SOCKET"}

// socketPath returns the path of the socket a handle variable names, or "" if
// it names none, such as a TCP address.
func socketPath(name, value string) string {
	if name == "TMUX" { // socket,pid,session
		value, _, _ = strings.Cut(value, ",")
	}
	if rest, ok := strings.CutPrefix(value, "unix://"); ok {
		if unescaped, err := url.PathUnescape(rest); err == nil {
			rest = unescaped
		}
		value = rest
	} else {
		value = strings.TrimPrefix(value, "unix:")
	}
	if !filepath.IsAbs(value) {
		return ""
	}
	return filepath.Clean(value)
}

// hooksDir returns the directory git takes hooks from for the repository of the
// workspace, as core.hooksPath says in any of its settings files, or "". The
// floor covers .git/hooks, not where the setting points. Reading settings runs
// nothing.
func hooksDir(ws string) string {
	cmd := exec.Command("git", "-C", ws, "rev-parse", "--path-format=absolute", "--git-path", "hooks")
	cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return canon(strings.TrimSpace(string(out)))
}

// guardWorktree lets a git worktree commit: it grants the directory the
// worktree shares with the main checkout, and its own. It follows the .git file
// only if the main checkout lists this workspace as its worktree, so that a
// prepared .git file cannot open another repository. The files that say where
// the repository is, and its settings, stay read-only.
func guardWorktree(p *policy.Policy, ws string) error {
	common, own, ok := worktree(ws)
	if !ok {
		return nil
	}
	// Written as coming from ${workspace}, so that it reaches past a hidden
	// real home as the workspace does.
	var read, write, protect []policy.Rule
	for _, r := range []struct {
		section, dir, rest string
	}{
		{"filesystem.read", common, "/**"},
		{"filesystem.write", common, "/objects/**"},
		{"filesystem.write", common, "/refs/**"},
		{"filesystem.write", common, "/logs/**"},
		{"filesystem.write", common, "/packed-refs"},
		{"filesystem.write", common, "/packed-refs.lock"},
		{"filesystem.write", own, "/**"},
		{"worktree", own, "/config*"},
		{"worktree", own, "/commondir"},
		{"worktree", own, "/gitdir"},
		{"worktree", own, "/modules/**"},
		{"worktree", own, "/hooks/**"},
	} {
		at, err := glob.Under(r.dir, r.rest)
		if err != nil {
			return err
		}
		rule := policy.Rule{Section: r.section, Text: "${workspace}/.git leads to " + r.dir + r.rest, Origin: policy.Origin{File: ws + "/.git"}, Path: at}
		switch r.section {
		case "filesystem.read":
			read = append(read, rule)
		case "filesystem.write":
			write = append(write, rule)
		default:
			protect = append(protect, rule)
		}
	}
	p.Grant(false, read...)
	p.Grant(true, write...)
	for _, r := range protect {
		p.Protect(r)
	}
	return nil
}

// worktree returns the git directory that a worktree shares with its main
// checkout, and its own, if the workspace is a worktree and the main checkout
// points back at it.
func worktree(ws string) (common, own string, ok bool) {
	read := func(path string) (string, bool) {
		if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
			return "", false
		}
		b, err := os.ReadFile(path)
		return strings.TrimSpace(string(b)), err == nil
	}
	resolve := func(base, path string) string {
		if !filepath.IsAbs(path) {
			path = filepath.Join(base, path)
		}
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			return ""
		}
		return real
	}
	text, ok := read(ws + "/.git")
	if !ok {
		return "", "", false
	}
	to, found := strings.CutPrefix(text, "gitdir: ")
	if own = resolve(ws, to); !found || own == "" {
		return "", "", false
	}
	back, ok := read(own + "/gitdir")
	if !ok || resolve(own, back) != resolve(ws, ".git") {
		return "", "", false
	}
	dir, ok := read(own + "/commondir")
	if common = resolve(own, dir); !ok || common == "" || filepath.Dir(own) != common+"/worktrees" {
		return "", "", false
	}
	for _, name := range []string{"HEAD", "objects", "refs"} {
		if _, err := os.Stat(common + "/" + name); err != nil {
			return "", "", false
		}
	}
	return common, own, true
}

// envLinks lists symlinks called .env or similar in the workspace and one level
// below. The kernel reports what a symlink leads to, not its name.
func envLinks(ws string) []string {
	var out []string
	look := func(dir string) (below []string) {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			switch path := dir + "/" + e.Name(); {
			case e.IsDir():
				below = append(below, path)
			case e.Type() == fs.ModeSymlink && strings.HasPrefix(e.Name(), ".env"):
				out = append(out, path)
			}
		}
		return below
	}
	for _, dir := range look(ws) {
		look(dir)
	}
	return out
}

// submodules lists the git directories below .git/modules, and the directories
// that a slash in the name of a submodule makes. The sensitive list covers only
// the first level. Below it git replaces files of its own, and a pattern cannot
// tell those from directories.
func submodules(modules string) []string {
	var out []string
	entries, _ := os.ReadDir(modules)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := modules + "/" + e.Name()
		out = append(out, dir)
		if _, err := os.Stat(dir + "/HEAD"); err == nil {
			out = append(out, submodules(dir+"/modules")...)
		} else {
			out = append(out, submodules(dir)...)
		}
	}
	return out
}
