package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
)

// Found by an adversarial review of the policy core.

const denyKey = "version: 0\nextends: [base]\nfilesystem: {write: ['${workspace}/**'], deny: ['${workspace}/a/b/key']}\n"

// Decide needs the raw operation to protect parents of denied paths, but
// Events merges all writes to a path and keeps the first operation only.
func TestReviewRenameOfPinnedParentSurvivesEventMerging(t *testing.T) {
	p := load(t, denyKey)
	unlink := event.Record{RawOp: "file-write-unlink", Arg: "/Users/dev/proj/a", Verdict: event.Allow, Count: 1}
	wouldDeny := func(recs ...event.Record) (n int) {
		for _, e := range (&event.Trace{Records: recs}).Events() {
			if !Decide(p, e).Allow {
				n++
			}
		}
		return n
	}
	if wouldDeny(unlink) != 1 {
		t.Fatal("setup: the rename alone should be denied")
	}
	mode := unlink
	mode.RawOp = "file-write-mode"
	if wouldDeny(mode, unlink) != 1 {
		t.Error("chmod a; mv a b: the denied rename disappeared from the trace's events")
	}
}

// "*" never covers an IP literal. The system resolver, which Go's dialer uses,
// was measured to turn each of these into an address with no DNS query.
func TestReviewStarCoversNoSpellingOfAnAddress(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nnetwork: {allow: ['*']}\n")
	for host, addr := range map[string]string{
		"127.1": "127.0.0.1", "0x7f000001": "127.0.0.1", "2130706433": "127.0.0.1",
		"0": "0.0.0.0", "0177.0.0.1": "177.0.0.1",
		"localho\u017ft": "127.0.0.1",
	} {
		if d := Decide(p, event.Event{Kind: event.NetConnect, Target: host + ":443"}); d.Allow {
			t.Errorf("%s:443 is allowed by %q, but connects to %s", host, d.Rule, addr)
		}
	}
}

// IP literals are denied unless listed as literals (§5.1, rule 7).
func TestReviewHostWildcardNeverCoversAnAddress(t *testing.T) {
	p, err := tryLoad(t, "version: 0\nextends: [base]\nnetwork: {allow: ['*.0.0.1']}\n")
	if err != nil {
		return // rejecting the entry is just as good
	}
	check(t, p, []want{{event.NetConnect, "10.0.0.1:443", false, ByDefault}})
}

// An overlay that extends base for its reads must not switch the user's
// exec.default from deny back to allow. Neither may a preset that happens to
// be listed later (§5.1, rules 2 and 12).
func TestReviewPresetDoesNotLoosenExecDefault(t *testing.T) {
	ls := event.Event{Kind: event.ProcExec, Target: "/bin/ls"}
	strict := "version: 0\nexec: {default: deny}\n"
	if Decide(load(t, strict), ls).Allow {
		t.Fatal("setup: exec should be denied")
	}
	if Decide(load(t, strict, "version: 0\nextends: [base]\nfilesystem: {read: [/opt/tool/**]}\n"), ls).Allow {
		t.Error("an overlay that only adds a read, and extends base, turned exec.default into allow")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "strict.yaml"), []byte(strict), 0o644)
	main := filepath.Join(dir, "main.yaml")
	os.WriteFile(main, []byte("version: 0\nextends: [./strict.yaml, base]\n"), 0o644)
	doc, err := Loader{Presets: testPresets}.Load(main)
	if err != nil {
		t.Fatal(err)
	}
	if doc.ExecDefault.Value != "deny" {
		t.Error("extends: [./strict.yaml, base] lets base undo the deny of strict.yaml")
	}
}

// An overlay is applied on top. If the policy already extends the same file,
// the overlay is skipped and its settings lose to the policy's own.
func TestReviewOverlayAlreadyExtendedStillApplies(t *testing.T) {
	dir := t.TempDir()
	strict, main := filepath.Join(dir, "strict.yaml"), filepath.Join(dir, "main.yaml")
	os.WriteFile(strict, []byte("version: 0\nexec: {default: deny}\n"), 0o644)
	os.WriteFile(main, []byte("version: 0\nextends: [./strict.yaml]\nexec: {default: allow}\n"), 0o644)
	doc, err := Loader{}.Load(main, strict)
	if err != nil {
		t.Fatal(err)
	}
	if doc.ExecDefault.Value != "deny" {
		t.Errorf("--overlay strict.yaml was ignored: exec.default is %s", doc.ExecDefault.Value)
	}
}

// A known gap (docs/policy-reference.md). Renaming the directory a "*" stands
// for moves the denied file out from under its rule. Guarding against it would
// forbid removing any file beside that directory. Lint warns about such denies.
func TestKnownGapParentMatchedByWildcardCanBeMoved(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nfilesystem: {write: ['${workspace}/**'], deny: ['${workspace}/*/secret']}\n")
	mv := Decide(p, event.Event{Kind: event.FSWrite, RawOp: "file-write-unlink", Target: "/Users/dev/proj/a"})
	put := Decide(p, event.Event{Kind: event.FSWrite, RawOp: "file-write-create", Target: "/Users/dev/proj/x/a"})
	read := Decide(p, event.Event{Kind: event.FSRead, Target: "/Users/dev/proj/x/a/secret"})
	if !(mv.Allow && put.Allow && read.Allow) {
		t.Error("the gap is closed; update the documentation and the lint warning")
	}
}

// The floor cannot hold a submodule in a nested directory in place.
func TestKnownGapNestedSubmoduleCanBeMoved(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nfilesystem: {write: ['${workspace}/**']}\n")
	for dir, want := range map[string]bool{"/.git": false, "/.git/modules": false, "/.git/modules/a": false, "/.git/modules/a/b": true, "/x.git": false} {
		mv := Decide(p, event.Event{Kind: event.FSWrite, RawOp: event.OpUnlink, Target: "/Users/dev/proj" + dir})
		if mv.Allow != want {
			t.Errorf("moving %s: allowed = %v, want %v", dir, mv.Allow, want)
		}
	}
}

// §7.4: "in any git repository the hooks directory and the config file". A
// submodule's repository is .git/modules/NAME, and a bare one is NAME.git.
// Shell history is on the list too, and fish keeps its own.
func TestReviewFloorCoversEveryRepositoryAndShell(t *testing.T) {
	p := load(t, "version: 0\nextends: [base]\nfilesystem: {write: ['~/**']}\n")
	check(t, p, []want{
		{event.FSWrite, "/Users/dev/proj/.git/modules/lib/hooks/post-checkout", false, ByFloor},
		{event.FSWrite, "/Users/dev/proj/.git/modules/lib/config", false, ByFloor},
		{event.FSWrite, "/Users/dev/proj/mirror.git/hooks/post-receive", false, ByFloor},
		{event.FSRead, "/Users/dev/.local/share/fish/fish_history", false, ByFloor},
	})
}

// The base preset makes ${tmp}/** writable, and TMPDIR sets ${tmp}. Workspaces
// that contain the home are refused; the same goes for a temporary directory.
func TestReviewTmpMustNotContainHome(t *testing.T) {
	for _, tmp := range []string{"/", "/Users", "/Users/dev"} {
		d := testDirs
		d.Tmp = tmp
		doc := &Document{ExecDefault: Text{Value: "allow"}, Write: []Text{{Value: "${tmp}/**"}}}
		p, err := Resolver{Dirs: d}.Resolve(doc)
		if err != nil {
			continue
		}
		if Decide(p, event.Event{Kind: event.FSWrite, Target: "/Users/dev/Documents/thesis"}).Allow {
			t.Errorf("TMPDIR=%s makes the whole home writable", tmp)
		}
	}
}

// Without a home directory, as with a trace header that lacks one, the "~"
// half of the floor vanishes without an error.
func TestReviewFloorNeedsAHome(t *testing.T) {
	doc := &Document{ExecDefault: Text{Value: "allow"}, Read: []Text{{Value: "/**"}}}
	p, err := Resolver{Dirs: Dirs{Workspace: "/w", Tmp: "/t"}}.Resolve(doc)
	if err != nil {
		return
	}
	if Decide(p, event.Event{Kind: event.FSRead, Target: "/Users/dev/.ssh/id_ed25519"}).Allow {
		t.Error("no home directory is known, and SSH keys are readable instead of the policy being refused")
	}
}

// A strange home directory in a trace header is bad input, not a crash.
func TestReviewControlCharacterInHomeIsAnError(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("Resolve panicked: %v", r)
		}
	}()
	d := testDirs
	d.Home, d.RealHome = "/Users/a\nb", "/Users/a\nb"
	if _, err := (Resolver{Dirs: d}).Resolve(&Document{ExecDefault: Text{Value: "allow"}}); err == nil {
		t.Error("accepted")
	}
}

// §5.1 rule 14: "The real home is then denied unless a rule names it through
// ${realhome}."
func TestReviewThrowawayHomeDeniesTheRealOne(t *testing.T) {
	d := testDirs
	d.Home, d.Workspace = "/private/tmp/run/home", "/work"
	doc := &Document{ExecDefault: Text{Value: "allow"}, HomeMode: Text{Value: "throwaway"}, Read: []Text{{Value: "/Users/**"}}}
	p, err := Resolver{Dirs: d}.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	if dec := Decide(p, event.Event{Kind: event.FSRead, Target: "/Users/dev/notes"}); dec.Allow {
		t.Errorf("the real home is readable through %q", dec.Rule)
	}
}

// "/a/" is an error that explains itself. After a variable the slash is
// dropped, and the entry covers the directory but nothing in it.
func TestReviewTrailingSlashAfterVariableIsAnError(t *testing.T) {
	for _, entry := range []string{"${realhome}/", "~/"} {
		_, err := tryLoad(t, fmt.Sprintf("version: 0\nextends: [base]\nfilesystem: {deny: ['%s']}\n", entry))
		if err == nil {
			t.Errorf("deny %s was accepted; it protects no file", entry)
		}
	}
}

// One extra space joins two entries into the single path "~/a - ~/b".
func TestReviewMisindentedEntryIsAnError(t *testing.T) {
	_, err := tryLoad(t, "version: 0\nextends: [base]\nfilesystem:\n  deny:\n    - ~/a\n     - ~/b\n")
	if err == nil {
		t.Error("two deny entries became one that matches neither path, without an error")
	}
}

// The kernel resolves paths before it reports them, so this needs another
// source of events. Even so, an unresolved path must not pass as harmless.
func TestReviewUnresolvedPathIsNotAllowed(t *testing.T) {
	p := load(t, sample)
	for _, path := range []string{
		"/Users/dev/proj/../.ssh/id_ed25519", "/Users/dev/proj//secrets/k", "/Users/dev/proj/./secrets/k",
	} {
		if d := Decide(p, event.Event{Kind: event.FSRead, Target: path}); d.Allow {
			t.Errorf("%s is allowed by %q", path, d.Rule)
		}
	}
}
