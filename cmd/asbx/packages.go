package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/pogao/agent-sandbox/internal/policy"
)

// The clients of a package proxy (docs/package-proxy-plan.md). The network
// rule is the guarantee; this is the convenience. A client left alone asks
// its public registry and is refused.

// gemrcFile is where asbx writes the file that GEMRC names: the run's own
// temporary directory, which base opens and which goes when the run ends.
func gemrcFile(dirs policy.Dirs) string { return filepath.Join(dirs.Tmp, "asbx-gemrc") }

// setUpPackages writes the files that gem and cargo read, once env holds the
// run's variables. It returns what it could not set up, for the start line.
func setUpPackages(k *policy.Packages, env map[string]string, dirs policy.Dirs, throwaway bool) ([]string, error) {
	if k == nil {
		return nil, nil
	}
	if u := k.URL("rubygems"); u != "" {
		text := fmt.Sprintf("# Written by asbx for one run: gems come only through the package proxy.\n---\n:sources:\n- '%s/'\n", strings.TrimRight(u, "/"))
		if err := os.WriteFile(gemrcFile(dirs), []byte(text), 0o644); err != nil {
			return nil, err
		}
	}
	u := k.URL("cargo")
	if u == "" {
		return nil, nil
	}
	cargoHome := env["CARGO_HOME"]
	if cargoHome == "" {
		cargoHome = filepath.Join(env["HOME"], ".cargo")
	}
	file := filepath.Join(cargoHome, "config.toml")
	switch {
	case !throwaway:
		return []string{"cargo is not set up: its file is in your home (" + tilde(dirs, file) + "), which asbx does not change; docs/policy-reference.md shows the lines to add"}, nil
	case !within(canon(cargoHome), dirs.Home):
		return []string{"cargo is not set up: CARGO_HOME is " + cargoHome + ", outside the throwaway home"}, nil
	}
	if _, err := os.Lstat(file); !errors.Is(err, fs.ErrNotExist) {
		return []string{"cargo is not set up: " + tilde(dirs, file) + " came with home.copy_in, and asbx leaves it as it is"}, nil
	}
	text := fmt.Sprintf("# Written by asbx for one run with a throwaway home: crates come only through the package proxy.\n[source.crates-io]\nreplace-with = \"asbx-package-proxy\"\n\n[source.asbx-package-proxy]\nregistry = \"sparse+%s\"\n", u)
	if err := os.MkdirAll(cargoHome, 0o700); err != nil {
		return nil, err
	}
	return nil, os.WriteFile(file, []byte(text), 0o600)
}

func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, dir+"/")
}
