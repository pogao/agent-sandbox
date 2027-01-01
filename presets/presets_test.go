package presets

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The default picks from the command alone, and a program in the workspace
// picks nothing.
func TestDefault(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin, ws := root+"/bin", root+"/ws"
	for _, d := range []string{bin, ws} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{bin + "/opencode", ws + "/claude", ws + "/opencode"} {
		if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(ws+"/claude", bin+"/claude"); err != nil {
		t.Fatal(err)
	}
	for command, want := range map[string][]string{
		bin + "/opencode":        {"default", "agent/opencode"},
		ws + "/opencode":         {"default"},
		bin + "/claude":          {"default"}, // leads into the workspace
		"/bin/sh":                {"default"},
		root + "/missing":        {"default"},
		bin + "/../bin/opencode": {"default", "agent/opencode"},
	} {
		if got := Default(command, ws); !slices.Equal(got, want) {
			t.Errorf("Default(%s) = %v, want %v", command, got, want)
		}
	}
	const brew = "/opt/homebrew/bin/git"
	if _, err := os.Stat(brew); err == nil {
		if got := Default(brew, ws); !slices.Contains(got, "toolchain/homebrew") {
			t.Errorf("Default(%s) = %v, want toolchain/homebrew", brew, got)
		}
	}
}
