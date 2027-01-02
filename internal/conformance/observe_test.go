package conformance

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/event"
)

// Observe records what a command needs without handing it what the guarded
// list keeps, secret-looking variables, the pasteboard, the trust services, or
// mounts, and says that it is not a boundary. A refused read of a guarded
// place is recorded, and policy generate names it for review.
func TestIntegrationObserveKeepsWhatIsGuarded(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	w.setup(group{Setup: []string{"write $HOME/.config/gh/hosts.yml GH-CANARY", "write $HOME/.npmrc x", "write $WS/in.txt x"}})
	gh, npmrc := w.dirs.Home+"/.config/gh/hosts.yml", w.dirs.Home+"/.npmrc"

	res, errOut, tr := w.fakeRun(asbx, fake, "observe", nil,
		"read $HOME/.config/gh/hosts.yml", "read $HOME/.npmrc", "read $WS/in.txt",
		"exec /usr/bin/pbpaste -pboard ruler", "exec /usr/sbin/diskutil list")
	if !strings.Contains(errOut, "asbx: observe records what the command does and is not a boundary") {
		t.Errorf("no line that observe is not a boundary:\n%s", errOut)
	}
	if !strings.Contains(errOut, "not passed, because they look like secrets or point at a service outside the sandbox: SECRET_TOKEN.") || slices.Contains(tr.EnvNames, "SECRET_TOKEN") {
		t.Errorf("SECRET_TOKEN was passed, or its withholding not said (names %v):\n%s", tr.EnvNames, errOut)
	}
	for _, c := range []struct {
		op   string
		ok   bool
		kind event.Kind
		what string
	}{
		{"read " + gh, false, event.FSRead, gh},
		{"read " + npmrc, false, event.FSRead, npmrc},
		{"read " + w.dirs.Workspace + "/in.txt", true, event.FSRead, w.dirs.Workspace + "/in.txt"},
		{"exec /usr/bin/pbpaste -pboard ruler", false, event.Platform, "mach-lookup com.apple.pasteboard.1"},
		{"exec /usr/sbin/diskutil list", false, event.Platform, "mach-lookup com.apple.DiskArbitration.diskarbitrationd"},
	} {
		if r := res[c.op]; r.OK != c.ok && c.kind != event.Platform { // a program may fail, or print nothing
			t.Errorf("%s: ok=%v (%s), want %v", c.op, r.OK, r.Error, c.ok)
		}
		want := event.Deny
		if c.ok {
			want = event.Allow
		}
		if e, found := find(tr, c.kind, c.what); !found || e.Verdict != want {
			t.Errorf("%s: %s %s recorded=%v as %s, want %s", c.op, c.kind, c.what, found, e.Verdict, want)
		}
	}
	lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
	named := false
	for _, e := range lf.entries {
		named = named || e.Target == gh && e.Verdict == event.Deny && e.By == "guarded list" && strings.HasPrefix(e.Rule, "guarded ")
	}
	if !named {
		t.Errorf("the log does not name the guarded list for %s", gh)
	}

	// policy generate names the refused read for review, and writes no rule
	// that opens it.
	gen := exec.Command(asbx, "policy", "generate", "--out", w.root+"/draft", w.root+"/trace/trace.jsonl")
	gen.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	draft, _ := os.ReadFile(w.root + "/draft/policy.yaml")
	review, _ := os.ReadFile(w.root + "/draft/review.md")
	if strings.Contains(string(draft), ".config/gh") || !strings.Contains(string(review), ".config/gh") {
		t.Errorf("the draft opens ~/.config/gh, or the review does not name it:\n%s\n%s", draft, review)
	}

	// A variable the owner names is passed.
	_, errOut, tr = w.fakeRun(asbx, fake, "observe", []string{"--pass", "SECRET_TOKEN"}, "read $WS/in.txt")
	if !slices.Contains(tr.EnvNames, "SECRET_TOKEN") || strings.Contains(errOut, "not passed") {
		t.Errorf("--pass SECRET_TOKEN: names %v\n%s", tr.EnvNames, errOut)
	}
}
