package main

import (
	"fmt"
	"io/fs"
	"os"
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

	ws := p.Dirs.Workspace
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
