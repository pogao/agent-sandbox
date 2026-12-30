package policy

import (
	"os"
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// Canon resolves a path the way the kernel reports it: symlinks followed, also
// when the last one points at nothing, and "/System/Volumes/Data/x" written as
// "/x". Parts that do not exist are kept as they are. links are the symlinks
// met on the way, each named by its own resolved location: whoever can replace
// one of them changes what the path leads to.
func Canon(p string) (real string, links []string) {
	todo := split(path.Clean(p))
	real = ""
	for steps := 0; len(todo) > 0; steps++ {
		name := todo[0]
		todo = todo[1:]
		if name == ".." {
			real = strings.TrimSuffix(path.Dir("/"+strings.TrimPrefix(real, "/")), "/")
			continue
		}
		next := real + "/" + name
		target, err := os.Readlink(next)
		if err != nil || steps > 255 {
			real = next
			continue
		}
		if !slices.Contains(links, next) {
			links = append(links, next)
		}
		if strings.HasPrefix(target, "/") {
			real = ""
		}
		todo = append(split(path.Clean(target)), todo...)
	}
	if real == "" {
		real = "/"
	}
	for i, l := range links {
		links[i] = dataVolume(l)
	}
	return dataVolume(real), links
}

func split(p string) []string {
	return slices.DeleteFunc(strings.Split(p, "/"), func(s string) bool { return s == "" || s == "." })
}

// dataVolume undoes the one alias that is not a symlink: macOS shows the
// writable volume both at "/" and at "/System/Volumes/Data".
func dataVolume(p string) string {
	const mount = "/System/Volumes/Data/"
	if runtime.GOOS == "darwin" && len(p) > len(mount) && glob.Fold(p[:len(mount)]) == glob.Fold(mount) {
		return p[len(mount)-1:]
	}
	return p
}
