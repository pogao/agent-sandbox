package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

const uvPolicy = "version: 0\nextends: [base, toolchain/uv]\nfilesystem: {write: ['${workspace}/**']}\n"

// uv opens sdists-v*/.git in its cache for writing whenever it starts. asbx
// puts a link to /dev/null there, and the run can neither change the link nor
// move the directories that hold it. internal/conformance,
// TestIntegrationUVCache, tries the same operations in the sandbox.
func TestUVCache(t *testing.T) {
	s := newSandbox(t)
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", uvPolicy))
	state := s.dirs.State()
	cache := state + "/uv"
	env := map[string]string{"UV_CACHE_DIR": cache}
	if notes := setUpUV(p, env, s.dirs); len(notes) != 0 {
		t.Fatalf("notes: %q", notes)
	}
	for _, b := range uvBuckets {
		if target, err := os.Readlink(cache + "/" + b + "/.git"); err != nil || target != "/dev/null" {
			t.Errorf("%s/.git: %q %v", b, target, err)
		}
	}
	for _, c := range []struct {
		op, target string
		want       bool
	}{
		{event.OpUnlink, cache + "/sdists-v9", false},
		{event.OpUnlink, cache, false},
		{event.OpUnlink, state, false},
		{event.OpUnlink, cache + "/sdists-v9/.git", false},
		{event.OpCreate, cache + "/sdists-v9/.git", false},
		{event.OpCreate, cache + "/other/.git", false},
		{"file-write-data", cache + "/sdists-v9/.gitignore", true},
		{event.OpCreate, cache + "/archive-v0/a", true},
		{event.OpUnlink, cache + "/archive-v0/a", true},
		{event.OpUnlink, cache + "/archive-v0", true},
	} {
		if got := allows(p, event.FSWrite, c.op, c.target); got != c.want {
			t.Errorf("%s %s: allow=%v, want %v", c.op, tilde(s.dirs, c.target), got, c.want)
		}
	}
	d := policy.Decide(p, event.Event{Kind: event.FSWrite, RawOp: event.OpUnlink, Target: cache + "/sdists-v9"})
	if !strings.Contains(d.Rule, "uv cache") || !strings.Contains(d.Note, "would move a denied path") {
		t.Errorf("moving a bucket: %+v", d)
	}
	// The next run finds the links there and adds the same pins.
	q := s.load(s.dirs.Tmp + "/policy.yaml")
	if notes := setUpUV(q, env, s.dirs); len(notes) != 0 || allows(q, event.FSWrite, event.OpUnlink, cache) {
		t.Errorf("second run: notes %q, cache movable: %v", notes, allows(q, event.FSWrite, event.OpUnlink, cache))
	}

	// ${tmp} exists for the run alone too, and base lets the run write it.
	env["UV_CACHE_DIR"] = s.dirs.Tmp + "/uv"
	q = s.load(s.dirs.Tmp + "/policy.yaml")
	if notes := setUpUV(q, env, s.dirs); len(notes) != 0 || allows(q, event.FSWrite, event.OpUnlink, s.dirs.Tmp+"/uv/sdists-v11") {
		t.Errorf("in ${tmp}: notes %q", notes)
	}
	if q := s.load(s.write(s.dirs.Tmp+"/deny.yaml", "version: 0\nextends: [base, toolchain/uv]\nfilesystem: {deny_write: ['${tmp}/uv/**']}\n")); !slices.Equal(setUpUV(q, env, s.dirs),
		[]string{"uv is not set up: the policy does not let the run write ${tmp}/uv, which UV_CACHE_DIR names"}) {
		t.Error("a cache the run may not write was set up")
	}
	if target, _ := os.Readlink(s.dirs.Tmp + "/uv/sdists-v11/.git"); target != "/dev/null" {
		t.Errorf("in ${tmp}: the link leads to %q", target)
	}
}

// asbx makes the link only in ${state} and ${tmp}, never through a link, and
// leaves an entry that is there alone.
func TestUVCacheLeavesOthersAlone(t *testing.T) {
	s := newSandbox(t)
	p := s.load(s.write(s.dirs.Tmp+"/policy.yaml", uvPolicy))
	if notes := setUpUV(p, map[string]string{}, s.dirs); len(notes) != 0 {
		t.Errorf("without UV_CACHE_DIR: %q", notes)
	}
	cache := s.dirs.State() + "/uv"

	// The owner's own cache, and the workspace: not asbx's to change.
	for _, dir := range []string{s.dirs.Home + "/.cache/uv", s.dirs.Workspace + "/uv-cache", "uv-cache"} {
		notes := setUpUV(p, map[string]string{"UV_CACHE_DIR": dir}, s.dirs)
		if len(notes) != 1 || !strings.Contains(notes[0], "outside ${state} and ${tmp}") {
			t.Errorf("%s: %q", dir, notes)
		}
		if _, err := os.Lstat(filepath.Join(dir, "sdists-v9")); err == nil {
			t.Errorf("%s: asbx made a bucket there", dir)
		}
	}

	// A file that is there already, made outside the sandbox.
	s.write(cache+"/sdists-v9/.git", "")
	notes := setUpUV(p, map[string]string{"UV_CACHE_DIR": cache}, s.dirs)
	if len(notes) != 1 || !strings.Contains(notes[0], "${state}/uv/sdists-v9/.git: something else is there") {
		t.Errorf("notes: %q", notes)
	}
	if fi, err := os.Lstat(cache + "/sdists-v9/.git"); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the file was changed: %v %v", fi, err)
	}

	// A link where a directory should be, such as a run could have left where
	// nothing pinned the place, is not followed.
	s.must(os.RemoveAll(cache))
	s.must(os.Symlink(s.dirs.Workspace, cache))
	p = s.load(s.dirs.Tmp + "/policy.yaml")
	notes = setUpUV(p, map[string]string{"UV_CACHE_DIR": cache}, s.dirs)
	if len(notes) != 1 || !strings.Contains(notes[0], "uv is not a directory, and asbx does not follow a link") {
		t.Errorf("notes: %q", notes)
	}
	s.must(os.Remove(cache))
	s.must(os.MkdirAll(cache, 0o700))
	s.must(os.Symlink(s.dirs.Workspace, cache+"/sdists-v10"))
	p = s.load(s.dirs.Tmp + "/policy.yaml")
	notes = setUpUV(p, map[string]string{"UV_CACHE_DIR": cache}, s.dirs)
	if len(notes) != 1 || !strings.Contains(notes[0], "sdists-v10 is not a directory") {
		t.Errorf("notes: %q", notes)
	}
	entries, _ := os.ReadDir(s.dirs.Workspace)
	if len(entries) != 0 {
		t.Errorf("asbx wrote into the workspace through a link: %v", entries)
	}
	// The buckets that were fine got their link and their pins.
	if allows(p, event.FSWrite, event.OpUnlink, cache+"/sdists-v9") || !allows(p, event.FSWrite, event.OpUnlink, cache+"/sdists-v10") {
		t.Error("the pins do not follow what was set up")
	}
	for _, b := range uvBuckets {
		_, err := os.Readlink(cache + "/" + b + "/.git")
		if ok := err == nil; ok == (b == "sdists-v10") {
			t.Errorf("%s: link made: %v", b, ok)
		}
	}
	if !slices.Contains(uvBuckets, "sdists-v9") || !slices.Contains(uvBuckets, "sdists-v11") {
		t.Error("the buckets of uv 0.8 and 0.14 are measured; keep them")
	}
}
