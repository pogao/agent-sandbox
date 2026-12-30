package generate

import (
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

const (
	home      = "~"
	realHome  = "${realhome}"
	workspace = "${workspace}"
	tmp       = "${tmp}"
)

// place is a path, or a pattern, seen from one of the policy variables, so
// that runs with different directories can be compared. Root is empty for a
// path outside all of them.
type place struct {
	root string
	segs []string
}

func (p place) String() string {
	if len(p.segs) == 0 && p.root != "" {
		return p.root
	}
	return p.root + "/" + strings.Join(p.segs, "/")
}

func (p place) child(seg string) place { return place{p.root, append(slices.Clip(p.segs), seg)} }

func (p place) parent() (place, bool) {
	if len(p.segs) == 0 {
		return p, false
	}
	return place{p.root, p.segs[:len(p.segs)-1]}, true
}

func (p place) last() string {
	if len(p.segs) == 0 {
		return ""
	}
	return p.segs[len(p.segs)-1]
}

// own reports a place that belongs to the run: its workspace or its temp
// directory.
func (p place) own() bool { return p.root == workspace || p.root == tmp }

func splitPath(path string) []string {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil
	}
	return strings.Split(path, "/")
}

// parsePlace reads a pattern as a policy writes it.
func parsePlace(text string) place {
	for _, root := range []string{workspace, tmp, home, realHome} {
		if rest, ok := strings.CutPrefix(text, root); ok && (rest == "" || rest[0] == '/') {
			return place{root, splitPath(rest)}
		}
	}
	return place{segs: splitPath(text)}
}

type variable struct {
	name string
	segs []string
}

// variables lists what the policy variables mean in a run. Home comes before
// RealHome, so that "~" is used when they are the same.
func variables(d policy.Dirs) []variable {
	var out []variable
	for _, v := range []struct{ name, dir string }{{workspace, d.Workspace}, {tmp, d.Tmp}, {home, d.Home}, {realHome, d.RealHome}} {
		if v.dir != "" {
			out = append(out, variable{v.name, splitPath(v.dir)})
		}
	}
	return out
}

// locate names a path by the variable whose directory is nearest to it.
func locate(vars []variable, path string) place {
	segs := splitPath(path)
	best, depth := place{segs: segs}, 0
	for _, v := range vars {
		if len(v.segs) > depth && len(segs) >= len(v.segs) && slices.EqualFunc(segs[:len(v.segs)], v.segs, sameName) {
			best, depth = place{v.name, segs[len(v.segs):]}, len(v.segs)
		}
	}
	return best
}

func sameName(a, b string) bool { return a == b || glob.Fold(a) == glob.Fold(b) }

func places(texts ...string) []place {
	var out []place
	for _, t := range texts {
		if rest, ok := strings.CutPrefix(t, home); ok {
			out = append(out, parsePlace(realHome+rest))
		}
		out = append(out, parsePlace(t))
	}
	return out
}

var (
	// ceilings are directories that hold unrelated things. Granting one whole
	// would say nothing about what the agent needs, so no rule ends in
	// "CEILING/**".
	ceilings = places(
		"/", "/Applications", "/Library", "/Library/Application Support", "/Library/Caches", "/Library/Keychains", "/Library/Preferences",
		"/System", "/System/Volumes", "/System/Volumes/*", "/Users", "/Users/*", "/Volumes", "/Volumes/*", "/dev", "/home", "/home/*", "/opt",
		"/private", "/private/etc", "/private/tmp", "/private/var", "/private/var/*",
		"/private/var/folders/*", "/private/var/folders/*/*", "/private/var/folders/*/*/*",
		"/usr", "/usr/local",
		"~", "~/Desktop", "~/Documents", "~/Downloads", "~/Library", "~/Library/Application Support", "~/Library/Caches", "~/Library/Containers",
		"~/Library/Group Containers", "~/Library/Keychains", "~/Library/Logs", "~/Library/Preferences",
		"~/Library/CloudStorage", "~/Library/CloudStorage/*", "~/Library/CloudStorage/*/My Drive", "~/Library/Mail", "~/Library/Mail/*", "~/Library/Messages", "~/Library/Mobile Documents", "~/Library/Mobile Documents/*",
		"~/Movies", "~/Music", "~/Pictures",
		"~/.cache", "~/.config", "~/.local", "~/.local/share", "~/.local/state",
	)
	// stateHomes hold one directory per program, for data the program made
	// itself.
	stateHomes = places("~/.cache", "~/.local/share", "~/.local/state", "~/Library/Caches", "~/Library/Logs", "/private/var/folders/*/*/C")
	// packageDirs hold what a package manager downloaded. A new dependency
	// adds names that no earlier run could have shown.
	packageDirs = places("~/go/pkg", "~/.npm", "~/.bun/install/cache", "~/.cargo/registry", "~/.cargo/git", "~/.gradle/caches", "~/.m2/repository",
		"~/.yarn/berry/cache", "~/Library/pnpm/store")
	// installDirs hold one directory per installed package. A program loads its
	// files one after the other, so a denied run shows only the first of them.
	installDirs = places("/opt/homebrew/Cellar", "/opt/homebrew/lib/node_modules", "/opt/homebrew/lib/node_modules/@*",
		"/usr/local/Cellar", "/usr/local/lib/node_modules", "/usr/local/lib/node_modules/@*")
	// machineDirs have children named after the account, at random.
	machineDirs = places("/private/var/folders", "/private/var/folders/*")
)

// isPackage reports the directory of one installed package.
func isPackage(p place) bool {
	parent, ok := p.parent()
	return ok && !strings.Contains(p.last(), "*") && !strings.HasPrefix(p.last(), "@") && isOneOf(installDirs, parent)
}

func isOneOf(list []place, p place) bool {
	return slices.ContainsFunc(list, func(c place) bool { return c.root == p.root && overlap(c.segs, p.segs) })
}

// overlap reports whether some path matches both patterns. It may say yes
// wrongly when both have a wildcard in the same segment, never no wrongly.
func overlap(a, b []string) bool {
	switch {
	case len(a) == 0 && len(b) == 0:
		return true
	case len(a) > 0 && a[0] == "**":
		return overlap(a[1:], b) || len(b) > 0 && overlap(a, b[1:])
	case len(b) > 0 && b[0] == "**":
		return overlap(b, a)
	case len(a) == 0 || len(b) == 0:
		return false
	}
	return overlapName(a[0], b[0]) && overlap(a[1:], b[1:])
}

func overlapName(a, b string) bool {
	a, b = glob.Fold(a), glob.Fold(b)
	if !strings.Contains(a, "*") {
		a, b = b, a
	}
	if !strings.Contains(a, "*") {
		return a == b
	}
	if !strings.Contains(b, "*") {
		pat, err := glob.Parse("/" + a)
		return err != nil || pat.MatchFolded("/"+b)
	}
	head := func(s string) string { return s[:strings.IndexByte(s, '*')] }
	tail := func(s string) string { return s[strings.LastIndexByte(s, '*')+1:] }
	return (strings.HasPrefix(head(a), head(b)) || strings.HasPrefix(head(b), head(a))) &&
		(strings.HasSuffix(tail(a), tail(b)) || strings.HasSuffix(tail(b), tail(a)))
}
