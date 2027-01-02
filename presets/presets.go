// Package presets embeds the policy files that extends can name.
//
// A preset never lists a host under which anybody can get a name, such as
// *.github.io; a paste site, a webhook catcher, a tunnel, or a file drop; a
// loopback port or a socket of a service that acts for whoever connects, such
// as localhost:9222 or the Docker socket; or a Mach service that lint calls an
// error. lint's TestPresetsHaveNoErrors checks what it can of this.
package presets

import (
	"embed"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed *.yaml agent login toolchain
var FS embed.FS

// Default names the presets of the built-in policy for a command: default,
// the preset of the agent that the command names, and toolchain/homebrew if
// the program lies there. Only the command counts, never what the workspace
// holds (docs/design.md §5.1, rule 13), so a program in the workspace picks
// nothing. The report of a failed run names the toolchain presets that fit.
func Default(command, workspace string) []string {
	names := []string{"default"}
	exe, err := exec.LookPath(command)
	if err != nil {
		return names
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return names
	}
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return names
	}
	for _, p := range []string{exe, real} {
		if workspace != "" && (p == workspace || strings.HasPrefix(p, strings.TrimSuffix(workspace, "/")+"/")) {
			return names
		}
	}
	agent := "agent/" + filepath.Base(command)
	if _, err := fs.Stat(FS, agent+".yaml"); err == nil {
		names = append(names, agent)
	}
	if strings.HasPrefix(real, "/opt/homebrew/") {
		names = append(names, "toolchain/homebrew")
	}
	return names
}
