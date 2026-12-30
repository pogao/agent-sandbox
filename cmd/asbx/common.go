package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

// list is a flag that may be repeated.
type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func newFlags(usage string) *flag.FlagSet {
	fs := flag.NewFlagSet("asbx", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parse reads flags that may appear before or after the arguments, up to "--".
func parse(fs *flag.FlagSet, usage string, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, fmt.Errorf("%w\nusage: asbx %s", err, usage)
		}
		left := fs.Args()
		if n := len(args) - len(left); n > 0 && args[n-1] == "--" {
			return append(rest, left...), nil
		}
		if len(left) == 0 {
			return rest, nil
		}
		rest = append(rest, left[0])
		args = left[1:]
	}
}

func usageError(usage string) error { return errors.New("usage: asbx " + usage) }

// canon resolves symlinks in the longest existing prefix of a path.
func canon(path string) string {
	path = filepath.Clean(path)
	rest := ""
	for p := path; ; p = filepath.Dir(p) {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(real, rest)
		}
		if p == "/" || p == "." {
			return path
		}
		rest = filepath.Join(filepath.Base(p), rest)
	}
}

// accountHome is the home directory in the user database, whatever HOME says.
func accountHome() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return canon(u.HomeDir), nil
}

// currentDirs gives the policy variables their values for this invocation.
func currentDirs(workspace string) (policy.Dirs, error) {
	real, err := accountHome()
	if err != nil {
		return policy.Dirs{}, err
	}
	home := real
	if h := os.Getenv("HOME"); h != "" {
		home = canon(h)
	}
	if workspace == "" {
		workspace = "."
	}
	ws, err := filepath.Abs(workspace)
	if err != nil {
		return policy.Dirs{}, err
	}
	return policy.Dirs{Home: home, RealHome: real, Workspace: canon(ws), Tmp: canon(os.TempDir())}, nil
}

func traceDirs(t *event.Trace) policy.Dirs {
	return policy.Dirs{Home: t.Home, RealHome: t.RealHome, Workspace: t.Workspace, Tmp: t.Tmp}
}

func loadDocument(file string, overlays ...string) (*policy.Document, error) {
	if file == "" {
		return nil, errors.New("--policy FILE is required")
	}
	return policy.Loader{Presets: presets.FS}.Load(file, overlays...)
}

func resolve(doc *policy.Document, dirs policy.Dirs) (*policy.Policy, error) {
	return policy.Resolver{Dirs: dirs, Canon: canon}.Resolve(doc)
}
