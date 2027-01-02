package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

func TestDenialReport(t *testing.T) {
	dirs := policy.Dirs{Workspace: "/work/p", Home: "/Users/dev", RealHome: "/Users/dev", Tmp: "/private/tmp/r"}
	p, err := resolve(&policy.Document{ExecDefault: policy.Text{Value: "allow"}}, dirs)
	if err != nil {
		t.Fatal(err)
	}
	const forged = "/srv/x\nasbx: nothing is left to decide"
	for _, tt := range []struct {
		name, denied string
		exit         int
		want, not    string
	}{
		{"a good run", "", 0, "asbx: nothing is left to decide.", "asbx policy suggest"},
		{"a good run with an undecided denial", "/srv/x", 0, "Leave them denied", "nothing is left"},
		{"a failed run without a reason", "", 1, "nothing here explains why", ""},
		{"a failed run that wanted a key", "/Users/dev/.ssh/id_ed25519", 1, "if the denials above do not explain", ""},
		{"a file name that speaks for asbx", forged, 1, "/srv/x?asbx: nothing is left", "\nasbx: nothing is left"},
	} {
		trace := &event.Trace{Header: event.Header{Mode: "enforce", Workspace: dirs.Workspace, Home: dirs.Home, RealHome: dirs.RealHome, Tmp: dirs.Tmp, ExitCode: tt.exit}}
		if tt.denied != "" {
			trace.Records = []event.Record{{RawOp: "file-read-data", Arg: tt.denied, Verdict: event.Deny, Count: 1, Proc: "cat"}}
		}
		got := denialReport(p, trace, "trace.jsonl", "policy.yaml", nil, "")
		if !strings.Contains(got, tt.want) || tt.not != "" && strings.Contains(got, tt.not) {
			t.Errorf("%s: want %q and not %q in\n%s", tt.name, tt.want, tt.not, got)
		}
	}

	// The end of a run never offers a rule for the sign-in that asbx keeps
	// for Codex, and says what opens it.
	kept := &event.Trace{Header: event.Header{Mode: "enforce", Workspace: dirs.Workspace, Home: dirs.Home, RealHome: dirs.RealHome, Tmp: dirs.Tmp, ExitCode: 1},
		Records: []event.Record{{RawOp: "file-read-data", Arg: dirs.CodexLogin() + "/auth.json", Verdict: event.Deny, Count: 1, Proc: "codex"}}}
	if got := denialReport(p, kept, "trace.jsonl", "policy.yaml", nil, ""); !strings.Contains(got, "on the built-in sensitive list") ||
		!strings.Contains(got, "the sign-in that asbx keeps for Codex, which only a rule that names it opens, in a run given --allow-paid-models") || strings.Contains(got, "see what rules would allow") || strings.Contains(got, "nobody has decided") {
		t.Errorf("a denied read of the kept sign-in:\n%s", got)
	}

	hidden := &event.Trace{Header: event.Header{Mode: "enforce", Anonymous: true},
		Records: []event.Record{{RawOp: "file-read-data", Arg: "/Applications", Verdict: event.Deny, Count: 1, Proc: "ls"}}}
	if got := denialReport(p, hidden, "trace.jsonl", "policy.yaml", nil, ""); !strings.Contains(got, "hidden by --anonymous") || strings.Contains(got, "not covered") {
		t.Errorf("a listing that --anonymous hides is not put down to it:\n%s", got)
	}

	search := &event.Trace{Header: event.Header{Mode: "enforce", Home: "/Users/dev", ExitCode: 1}}
	for i := range 50 {
		search.Records = append(search.Records, event.Record{RawOp: "file-read-data", Arg: fmt.Sprintf("/Library/Part%c%c", 'A'+i/26, 'a'+i%26), Verdict: event.Deny, Count: 1, Proc: "find\nasbx: forged"})
	}
	search.Records = append(search.Records, event.Record{RawOp: "file-read-data", Arg: "/Users/dev/.toolrc", Verdict: event.Deny, Count: 1, Proc: "find\nasbx: forged"})
	got := denialReport(p, search, "trace.jsonl", "policy.yaml", nil, "")
	for _, want := range []string{"searched the disk and was refused in 51 places: ~/.toolrc, /Library/PartAa", "and 43 more", "if the denials above do not explain"} {
		if !strings.Contains(got, want) {
			t.Errorf("after a search, want %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "\nasbx: forged") || strings.Contains(got, "PartBx") {
		t.Errorf("a search is not summed up in one line:\n%s", got)
	}
	search.ExitCode = 0
	if got := denialReport(p, search, "trace.jsonl", "policy.yaml", nil, ""); !strings.Contains(got, "apart from the search, nothing is left to decide") {
		t.Errorf("a good run with a search gets an all-clear without it:\n%s", got)
	}
}

// A refused certificate check counts only as a system operation, and a program
// fails after it, or an agent ends well after its tool did not. The report
// names it and the page, and gives no all-clear.
func TestDenialReportNamesTheCertificateCheck(t *testing.T) {
	dirs := policy.Dirs{Workspace: "/work/p", Home: "/Users/dev", RealHome: "/Users/dev", Tmp: "/private/tmp/r"}
	doc := &policy.Document{ExecDefault: policy.Text{Value: "allow"},
		MachNotNeeded: []policy.Text{{Value: "com.apple.trustd.agent"}}}
	p, err := resolve(doc, dirs)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name    string
		records []event.Record
		exit    int
		want    []string
		not     []string
	}{
		{"curl failed", []event.Record{
			{RawOp: "mach-lookup", Arg: "com.apple.TrustEvaluationAgent", Verdict: event.Deny, Count: 2, Proc: "curl"},
			{RawOp: "mach-lookup", Arg: "com.apple.SystemConfiguration.configd", Verdict: event.Deny, Count: 1, Proc: "curl"},
		}, 60,
			[]string{"curl could not check a TLS certificate: the sandbox refused com.apple.TrustEvaluationAgent", "docs/troubleshooting.md", "2 system operations"},
			[]string{"nothing here explains", "nothing is left to decide", "asbx observe"}},
		{"an agent ended well", []event.Record{
			{RawOp: "mach-lookup", Arg: "com.apple.TrustEvaluationAgent", Verdict: event.Deny, Count: 1, Proc: "git-remote-http"},
		}, 0,
			[]string{"git-remote-http could not check a TLS certificate", "docs/troubleshooting.md"},
			[]string{"nothing is left to decide"}},
		{"trustd listed as not needed", []event.Record{
			{RawOp: "mach-lookup", Arg: "com.apple.trustd.agent", Verdict: event.Deny, Count: 1, Proc: "tool\nasbx: forged"},
		}, 1,
			[]string{"tool?asbx: forged could not check a TLS certificate: the sandbox refused com.apple.trustd.agent", "1 denied that the policy or its presets list as not needed"},
			[]string{"\nasbx: forged", "nothing here explains"}},
		{"granted by an overlay", []event.Record{
			{RawOp: "mach-lookup", Arg: "com.apple.TrustEvaluationAgent", Verdict: event.Allow, Count: 1, Proc: "curl"},
		}, 0,
			[]string{"nothing is left to decide"},
			[]string{"TLS certificate"}},
	} {
		trace := &event.Trace{Header: event.Header{Mode: "enforce", Workspace: dirs.Workspace, Home: dirs.Home, RealHome: dirs.RealHome, Tmp: dirs.Tmp, ExitCode: tt.exit}, Records: tt.records}
		got := denialReport(p, trace, "trace.jsonl", "policy.yaml", nil, "")
		for _, w := range tt.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: want %q in\n%s", tt.name, w, got)
			}
		}
		for _, n := range tt.not {
			if strings.Contains(got, n) {
				t.Errorf("%s: do not want %q in\n%s", tt.name, n, got)
			}
		}
	}
}

// run and observe refuse a workspace or a --tmp that the command could not
// start in, before they make anything, with a message that names the path and
// what is wrong with it. The kernel's own error names sandbox-exec instead.
func TestPrepareRefusesDirectoriesItCannotUse(t *testing.T) {
	root := canon(t.TempDir())
	ws, file, closed, readOnly := root+"/ws", root+"/file", root+"/closed", root+"/read-only"
	for _, err := range []error{os.Mkdir(ws, 0o755), os.WriteFile(file, nil, 0o644), os.Mkdir(closed, 0o000), os.Mkdir(readOnly, 0o555)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { os.Chmod(closed, 0o755); os.Chmod(readOnly, 0o755) })
	cases := []struct{ workspace, tmp, want string }{
		{root + "/missing", "", "workspace " + root + "/missing does not exist"},
		{file, "", "workspace " + file + " is not a directory"},
		{ws, root + "/missing", "--tmp " + root + "/missing does not exist"},
		{ws, file, "--tmp " + file + " is not a directory"},
	}
	if os.Geteuid() != 0 { // permissions do not stop root
		cases = append(cases,
			struct{ workspace, tmp, want string }{closed, "", "workspace " + closed + " cannot be read: permission denied"},
			struct{ workspace, tmp, want string }{ws, closed, "--tmp " + closed + " cannot be read: permission denied"},
			struct{ workspace, tmp, want string }{ws, readOnly, "--tmp " + readOnly + " cannot be written: permission denied"},
		)
	}
	out := root + "/out"
	for _, c := range cases {
		s := session{workspace: c.workspace, tmp: c.tmp, out: out}
		t.Cleanup(s.cleanup) // if it went on, it made a directory in /tmp
		if err := s.prepare([]string{"true"}); err == nil || err.Error() != c.want {
			t.Errorf("workspace %s, --tmp %q: %v, want %q", c.workspace, c.tmp, err, c.want)
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("workspace %s, --tmp %q: made %s before refusing", c.workspace, c.tmp, out)
		}
	}

	// A relative --tmp is taken from the current directory, as --out and
	// --workspace are.
	t.Chdir(root)
	if err := os.Mkdir(root+"/tmp", 0o755); err != nil {
		t.Fatal(err)
	}
	s := session{workspace: "ws", tmp: "tmp", out: "out"}
	if err := s.prepare([]string{"true"}); err != nil || s.dirs.Tmp != root+"/tmp" || s.dirs.Workspace != ws || s.out != out || s.ownTmp {
		t.Errorf("relative directories: %v, %+v", err, s)
	}

	// An --out that cannot be made says which flag it was.
	s = session{workspace: ws, out: file + "/out"}
	if err := s.prepare([]string{"true"}); err == nil || !strings.HasPrefix(err.Error(), "--out "+file+"/out cannot be made: mkdir "+file+": not a directory") {
		t.Errorf("--out below a file: %v", err)
	}
}

// The report writes the homes short in the rule that denied something and in
// the place it was written, as in the target.
func TestDenialReportWritesHomesShort(t *testing.T) {
	s := newSandbox(t)
	s.dirs.Home = s.dirs.Tmp + "/home"
	file := s.write(s.dirs.RealHome+"/policies/p.yaml", "version: 0\nexec: {default: allow}\nfilesystem: {deny: ['${realhome}/secret']}\n")
	p := s.load(file)
	d := s.dirs
	trace := &event.Trace{Header: event.Header{Mode: "enforce", Workspace: d.Workspace, Home: d.Home, RealHome: d.RealHome, Tmp: d.Tmp, ExitCode: 1},
		Records: []event.Record{{RawOp: "file-read-data", Arg: d.RealHome + "/secret", Verdict: event.Deny, Count: 1, Proc: "cat"}}}
	got := denialReport(p, trace, "trace.jsonl", "p.yaml", nil, "")
	if want := "  fs.read     ${realhome}/secret  (cat)  by filesystem.deny ${realhome}/secret at ${realhome}/policies/p.yaml:3:21\n"; !strings.Contains(got, want) {
		t.Errorf("want %q in\n%s", want, got)
	}
	if strings.Contains(got, d.RealHome) {
		t.Errorf("the account's home is written out:\n%s", got)
	}
}
