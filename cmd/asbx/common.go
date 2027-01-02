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

	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

// list is a flag that may be repeated.
type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func newFlags() *flag.FlagSet {
	fs := flag.NewFlagSet("asbx", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parsing, when set, is given every flag set that parse reads and the usage
// text that goes with it, so that a test can hold each command's flags
// against its usage text.
var parsing func(fs *flag.FlagSet, usage string)

// parse reads flags that may appear before or after the arguments, up to "--".
func parse(fs *flag.FlagSet, usage string, args []string) ([]string, error) {
	if parsing != nil {
		parsing(fs, usage)
	}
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

// canon resolves a path as the kernel reports it.
func canon(path string) string {
	real, _ := policy.Canon(path)
	return real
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

var errRequired = errors.New("--policy FILE is required")

func loadDocument(file string, overlays ...string) (*policy.Document, error) {
	if file == "" {
		return nil, errRequired
	}
	return policy.Loader{Presets: presets.FS}.Load(file, overlays...)
}

// loadPolicy gives a policy file the meaning it has in a workspace now.
func loadPolicy(file, workspace string, overlays ...string) (*policy.Policy, error) {
	doc, err := loadDocument(file, overlays...)
	if err != nil {
		return nil, err
	}
	dirs, err := currentDirs(workspace)
	if err != nil {
		return nil, err
	}
	return resolve(doc, dirs)
}

func resolve(doc *policy.Document, dirs policy.Dirs) (*policy.Policy, error) {
	return policy.Resolver{Dirs: dirs, Canon: policy.Canon}.Resolve(doc)
}
