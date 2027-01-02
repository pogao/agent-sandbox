package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// uv opens a file named .git in its cache for writing whenever it starts, so
// that git, run by a build in the cache, does not take the cache for part of a
// repository. The sensitive list refuses every entry of that name, also one
// that is there already, so uv cannot start in the sandbox. Before the run,
// asbx puts a link to /dev/null in its place. uv's write goes nowhere, git
// stops there as it does at uv's own empty file, the run cannot change the
// link, and the directories that hold it are pinned, so it cannot move either.

// uvBuckets are the directories of uv's cache that hold that file, one for
// each layout of the cache. sdists-v9 is uv 0.8's and sdists-v11 uv 0.14's,
// read from the programs; sdists-v10 is assumed to lie between them.
var uvBuckets = []string{"sdists-v9", "sdists-v10", "sdists-v11"}

// uvLinkTarget is where uv's writes go.
const uvLinkTarget = "/dev/null"

// setUpUV prepares the cache that UV_CACHE_DIR names, if it lies in ${state}
// or ${tmp}, which only sandboxed runs use, and the run may write it. It never
// follows a link on the way, and leaves an entry that is there alone. It
// returns what it could not set up, for the start line.
func setUpUV(p *policy.Policy, env map[string]string, dirs policy.Dirs) []string {
	cache := env["UV_CACHE_DIR"]
	if cache == "" {
		return nil
	}
	fail := func(format string, args ...any) []string {
		return []string{"uv is not set up: " + fmt.Sprintf(format, args...)}
	}
	var from string // the directory the walk starts from, which asbx trusts
	if filepath.IsAbs(cache) {
		cache = filepath.Clean(cache)
		for _, place := range []struct{ dir, from string }{{dirs.State(), dirs.Home}, {dirs.Tmp, dirs.Tmp}} {
			if place.dir != "" && within(cache, place.dir) {
				from = place.from
				break
			}
		}
	}
	if from == "" {
		return fail("UV_CACHE_DIR is %s, outside ${state} and ${tmp}, so the file named .git that uv needs there stays refused", tilde(dirs, cache))
	}
	// As the kernel will report it; the walk below refuses a link anyway.
	if d := policy.Decide(p, event.Event{Kind: event.FSWrite, Target: canon(cache + "/CACHEDIR.TAG")}); !d.Allow {
		return fail("the policy does not let the run write %s, which UV_CACHE_DIR names", tilde(dirs, cache))
	}
	root, err := os.OpenRoot(from)
	if err != nil {
		return fail("%v", err)
	}
	defer root.Close()
	rel, err := filepath.Rel(from, cache)
	if err != nil {
		return fail("%v", err)
	}
	dir, err := openDirs(root, rel)
	if err != nil {
		return fail("%s: %v", tilde(dirs, cache), err)
	}
	defer dir.Close()
	var notes []string
	for _, bucket := range uvBuckets {
		link := filepath.Join(cache, bucket, ".git")
		at, err := glob.Under(link, "")
		if err == nil {
			err = uvLink(dir, bucket)
		}
		if err != nil {
			notes = append(notes, fmt.Sprintf("uv is not set up for %s: %v", tilde(dirs, link), err))
			continue
		}
		p.Protect(policy.Rule{Section: "uv cache", Text: link, Path: at})
	}
	return notes
}

// uvLink puts the link in bucket, unless it is there already.
func uvLink(cache *os.Root, bucket string) error {
	dir, err := openDirs(cache, bucket)
	if err != nil {
		return err
	}
	defer dir.Close()
	err = dir.Symlink(uvLinkTarget, ".git")
	if !errors.Is(err, fs.ErrExist) {
		return err
	}
	if target, err := dir.Readlink(".git"); err == nil && target == uvLinkTarget {
		return nil
	}
	return errors.New("something else is there, which asbx leaves alone; uv cannot open it in the sandbox, so remove it outside")
}

// openDirs opens the directory rel below root, creating what is missing. A
// symlink on the way is refused, also one that appears while it walks.
func openDirs(root *os.Root, rel string) (*os.Root, error) {
	dir, err := root.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	if rel == "." {
		return dir, nil
	}
	for _, name := range strings.Split(rel, string(filepath.Separator)) {
		if err := dir.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			dir.Close()
			return nil, err
		}
		before, err := dir.Lstat(name)
		if err == nil && !before.IsDir() {
			err = fmt.Errorf("%s is not a directory, and asbx does not follow a link", name)
		}
		var next *os.Root
		if err == nil {
			next, err = dir.OpenRoot(name)
		}
		if err == nil {
			var after fs.FileInfo
			if after, err = next.Stat("."); err == nil && !os.SameFile(before, after) {
				err = fmt.Errorf("%s was replaced while asbx opened it", name)
			}
			if err != nil {
				next.Close()
			}
		}
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}
