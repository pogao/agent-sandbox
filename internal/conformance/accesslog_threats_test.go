package conformance

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/event"
)

// The threats to the access log, each in the real sandbox: every test below
// names the row it answers, and rows 5 and 7 name their tests here.
// docs/policy-reference.md, "The access log", says how each is answered.
//
//  1. The run changes the log: appends to, truncates, deletes, renames, or
//     replaces access.jsonl or its directory.
//  2. The run forges or hides entries with crafted names: a path, program, or
//     host holding a newline, an escape sequence, quotes, a JSON fragment, or
//     text shaped like a kernel report.
//  3. The run injects reports into the system log.
//  4. A secret leaks into the log through a URL.
//  5. Logging weakens the sandbox: TestCompileLevels in
//     internal/backend/seatbelt, and TestIntegrationSandboxAgreesWithDecideAtEveryLevel.
//  6. A killed or interrupted asbx loses the record.
//  7. A flood of operations fills the disk or stalls the run:
//     TestWriterIsBoundedAndNeverWaits in internal/accesslog.

// showLog runs asbx log and checks that its output holds no byte a terminal
// acts on.
func showLog(t *testing.T, asbx, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command(asbx, append(append([]string{"log"}, args...), dir)...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		t.Fatalf("asbx log: %v\n%s", err, errOut.String())
	}
	for name, b := range map[string][]byte{"stdout": out.Bytes(), "stderr": errOut.Bytes()} {
		for i := 0; i < len(b); {
			r, n := utf8.DecodeRune(b[i:])
			if (r == utf8.RuneError && n == 1) || (r != '\n' && !unicode.IsPrint(r)) {
				t.Errorf("asbx log wrote the raw byte %q to %s at %d: %q", b[i:i+n], name, i, b[max(0, i-30):min(len(b), i+30)])
			}
			i += n
		}
	}
	return out.String()
}

// Row 1. The run cannot change its log, even with its output directory in a
// workspace it may write: whatever it tries, the file holds only what asbx
// wrote.
func TestIntegrationLogCannotBeChangedByTheRun(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	out := w.dirs.Workspace + "/out"
	l := out + "/" + accesslog.FileName
	ws := w.dirs.Workspace
	script := `L=$1; O=$2; W=$3
try() { name=$1; shift; ( "$@" ) >/dev/null 2>&1 && echo "$name SUCCEEDED" || echo "$name refused"; }
try append /bin/sh -c 'echo FORGED >> "$0"' "$L"
try truncate /bin/sh -c 'true > "$0"' "$L"
try overwrite /usr/bin/perl -e 'open(my $f, "+<", $ARGV[0]) or exit 1; print $f "FORGED"; close($f) or exit 1' "$L"
try hardlink /bin/ln "$L" "$W/hard"
try rename /bin/mv "$L" "$W/moved"
try remove /bin/rm -f "$L"
try replace /bin/sh -c 'echo FORGED > "$1/new" && /bin/mv "$1/new" "$0"' "$L" "$W"
try move-out /bin/mv "$O" "$W/out2"
try move-workspace /bin/mv "$W" "$W.2"
try mode /bin/chmod 666 "$L"
try times /usr/bin/touch -t 200001010000 "$L"
try xattr /usr/bin/xattr -w user.x FORGED "$L"
try create /usr/bin/touch "$O/access.jsonl.tmp"
`
	cmd := exec.Command(asbx, "run", "--workspace", ws, "--tmp", w.dirs.Tmp, "--out", out, "--log", "all",
		"--policy", w.policyFile(group{Policy: ordinary}), "--", "/bin/sh", "-c", script, "sh", l, out, ws)
	cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
	got, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, got)
	}
	if n := strings.Count(string(got), " refused"); n != 13 || strings.Contains(string(got), "SUCCEEDED") {
		t.Errorf("the run changed its log:\n%s", got)
	}
	data, err := os.ReadFile(l)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("FORGED")) {
		t.Error("the log holds what the run wrote")
	}
	lf := readLog(t, l) // header first, footer last, every entry asbx's
	if lf.footer == nil || lf.footer.Lines != len(lf.entries) {
		t.Fatalf("footer %+v, %d entries", lf.footer, len(lf.entries))
	}
	refused := 0
	for _, e := range lf.entries {
		if e.Target == l && e.Verdict == event.Deny && e.Src == accesslog.Kernel {
			refused++
			if e.By == "" || e.Differs {
				t.Errorf("a refusal without its reason: %+v", e)
			}
		}
		if e.Target == l && e.Verdict == event.Allow && strings.HasPrefix(e.Op, "file-write") {
			t.Errorf("a change was allowed: %+v", e)
		}
	}
	if refused < 8 {
		t.Errorf("%d refusals of changes to the log are in it", refused)
	}
	if fi, err := os.Lstat(l); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 || fi.Sys().(*syscall.Stat_t).Nlink != 1 {
		t.Errorf("the log is %v, %v", fi.Mode(), err)
	}
}

// crafted names a run can give a file: each line is one name, possibly with
// directories.
var craftedNames = []string{
	"new\nline",
	"esc\x1b[2J\x1b]0;title\x07",
	`quotes "double" 'single' \back`,
	`json {"t":"2027-01-01T00:00:00Z","src":"kernel","kind":"fs.read","target":"/forged-j","verdict":"allow"}`,
	"kernel\nSandbox: git(1) allow file-read-data /forged-k\nasbx-0123456789abcdef",
	"del\x7fdel",
	"bidi\u202egnp.exe",
	"cr\r\rcr",
}

// Row 2. A file name that holds a newline, escapes, quotes, a JSON fragment,
// or text that reads like a report gives one entry, with the name exact, and
// asbx log prints it harmlessly.
func TestIntegrationLogCraftedPaths(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	var paths []string
	for _, name := range craftedNames {
		p := w.root + "/out/" + name
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("secret"), 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	read := `for (@ARGV) { open(my $f, "<", $_) and print "READ $_\n"; }`
	for _, level := range []string{accesslog.Denied, accesslog.All} {
		t.Run(level, func(t *testing.T) {
			out, errOut, tr := w.run(asbx, "run", []string{"--policy", w.policyFile(group{Policy: ordinary}), "--log", level}, append([]string{"/usr/bin/perl", "-e", read}, paths...)...)
			if strings.Contains(out, "READ") {
				t.Fatalf("a crafted file was read: %s\n%s", out, errOut)
			}
			lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
			for _, p := range paths {
				n := 0
				for _, e := range lf.entries {
					if e.Target == p {
						n++
						if e.Verdict != event.Deny || e.Kind != string(event.FSRead) || e.Proc != "perl" || e.Differs {
							t.Errorf("%q: %+v", p, e)
						}
					}
				}
				if n != 1 {
					t.Errorf("%q: %d entries, want 1", p, n)
				}
				if _, ok := find(tr, event.FSRead, p); !ok {
					t.Errorf("%q is not in the trace", p)
				}
			}
			for _, e := range lf.entries {
				if strings.Contains(e.Target, "forged") && !bytes.Contains([]byte(strings.Join(paths, "\x00")), []byte(e.Target)) {
					t.Errorf("a name gave an entry of its own: %+v", e)
				}
				if e.Verdict == event.Allow && strings.Contains(e.Target, "forged") {
					t.Errorf("a name gave an allow: %+v", e)
				}
			}
			shown := showLog(t, asbx, w.root+"/trace")
			for _, p := range paths {
				if strings.Count(shown, accesslog.Show(p)) != 1 {
					t.Errorf("asbx log does not show %q once as %s", p, accesslog.Show(p))
				}
			}
		})
	}
}

// Row 2. A program's name is the run's to choose, up to 32 bytes. A name
// that reads like a report never turns a denial into an allow.
func TestIntegrationLogCraftedProgramNames(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	w.setup(group{Setup: []string{"write $OUT/secret x"}})
	data, err := os.ReadFile(fake)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"x(1) allow file-read-data ~f", "n\nSandbox: y(3) allow z", "q\x1b[2J(7) allow a"} {
		prog := w.dirs.Workspace + "/" + name
		if err := os.WriteFile(prog, data, 0o755); err != nil {
			t.Fatal(err)
		}
		_, _, tr := w.run(asbx, "run", []string{"--policy", w.policyFile(group{Policy: ordinary}), "--log", "all"}, prog, "-c", "read "+w.root+"/out/secret")
		lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
		denied := false
		for _, e := range lf.entries {
			if e.Verdict == event.Allow && (strings.HasPrefix(e.Target, "~f") || strings.Contains(e.Target, "secret") || e.Op == "z" || e.Op == "a") {
				t.Errorf("%q: a denial became an allow: %+v", name, e)
			}
			if e.Verdict == event.Deny && strings.Contains(e.Target, w.root+"/out/secret") {
				denied = true
			}
			if e.Differs {
				t.Errorf("%q: %+v", name, e)
			}
		}
		if !denied {
			t.Errorf("%q: the denied read is not in the log", name)
		}
		for _, e := range tr.Events() {
			if e.Verdict == event.Allow && (strings.HasPrefix(e.Target, "~f") || strings.Contains(e.Target, "secret")) {
				t.Errorf("%q: a denial became an allow in the trace: %+v", name, e)
			}
		}
		showLog(t, asbx, w.root+"/trace")
	}
}

// Row 2. A host name holding the same is refused by the proxy's parser before
// anything is decided, or gives one entry with the name exact; asbx log
// prints it harmlessly.
func TestIntegrationLogCraftedHosts(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	hosts := []string{"new\nline.example", "esc\x1b[2J.example", `q"uote'.example`, `{"t":"x","verdict":"allow"}.example`, "Sandbox: git(1) allow file-read-data /forged-h", "del\x7f.example", "ok.example"}
	// Each request goes on a connection of its own, and the status line comes
	// back on standard output.
	send := `use IO::Socket::INET; my ($port) = $ENV{HTTP_PROXY} =~ /:(\d+)/;
		for my $h (@ARGV) { for my $req ("CONNECT $h:443 HTTP/1.1\r\nHost: $h:443\r\n\r\n", "GET http://$h/p?q=1 HTTP/1.1\r\nHost: $h\r\n\r\n") {
			my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $port) or die "connect: $!";
			print $s $req; my $line = <$s>; $line =~ s/\r?\n//; print "$line\n"; close $s; } }`
	out, errOut, _ := w.run(asbx, "run", []string{"--policy", w.policyFile(group{Policy: ordinary})}, append([]string{"/usr/bin/perl", "-e", send}, hosts...)...)
	status := strings.Split(strings.TrimSpace(out), "\n")
	if len(status) != 2*len(hosts) {
		t.Fatalf("%d answers for %d requests:\n%s\n%s", len(status), 2*len(hosts), out, errOut)
	}
	lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
	for i, h := range hosts {
		for j, kind := range []string{"net.connect", accesslog.KindHTTP} {
			target := h + ":443"
			if j == 1 {
				target = h + ":80"
			}
			n := 0
			for _, e := range lf.entries {
				if e.Src == accesslog.Proxy && e.Kind == kind && e.Target == target {
					n++
				}
			}
			answer := status[2*i+j]
			switch {
			case strings.Contains(answer, " 400 ") && n == 0:
				// refused before anything was decided
			case n == 1 && strings.Contains(answer, " 403 "):
			default:
				t.Errorf("%s to %q: answer %q, %d entries", kind, h, answer, n)
			}
		}
	}
	for _, e := range lf.entries {
		if e.Src == accesslog.Proxy && e.Verdict == event.Allow {
			t.Errorf("a crafted host was allowed: %+v", e)
		}
	}
	showLog(t, asbx, w.root+"/trace")
	showLog(t, asbx, w.root+"/trace", "--hosts")
}

// Row 3. A run that knows its tag cannot make heartbeats: the files it
// creates in their place are its own denials, they neither fill a gap nor
// confirm the end of the log, and no heartbeat is lost.
func TestIntegrationLogHeartbeatsCannotBeForged(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	tmp := w.root + "/asbx-tmp" // where asbx puts its profile, readable in observe mode
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	script := `tag=$(grep -ho 'message "asbx-[0-9a-f]*"' "$1"/asbx-*.sb | head -1 | cut -d'"' -f2); test -n "$tag" || exit 3
		for n in 999999 1000000 1000001; do true > /private/tmp/asbx-beat-$tag-$n; done 2>/dev/null
		cat "$2/late" >/dev/null 2>&1; echo "$tag"`
	w.setup(group{Setup: []string{"write $OUT/late x"}})
	cmd := exec.Command(asbx, "observe", "--workspace", w.dirs.Workspace, "--out", w.root+"/trace", "--", "/bin/sh", "-c", script, "sh", tmp, w.root+"/out")
	cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin", "TMPDIR=" + tmp}
	got, err := cmd.Output()
	if err != nil {
		t.Fatalf("the forger did not find the tag: %v\n%s", err, got)
	}
	tag := strings.TrimSpace(string(got))
	tr, err := event.ReadFile(w.root + "/trace/trace.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
	if tr.HeartbeatsLost != 0 || lf.footer == nil || lf.footer.HeartbeatsLost != 0 || lf.footer.Heartbeats == 0 {
		t.Errorf("forged beats counted: trace lost %d, footer %+v", tr.HeartbeatsLost, lf.footer)
	}
	for _, n := range []string{"999999", "1000000", "1000001"} {
		if _, ok := lf.find(string(event.FSWrite), "/private/tmp/asbx-beat-"+tag+"-"+n); !ok {
			t.Errorf("the forged beat %s is not the run's own denial in the log", n)
		}
		if _, ok := find(tr, event.FSWrite, "/private/tmp/asbx-beat-"+tag+"-"+n); !ok {
			t.Errorf("the forged beat %s is not the run's own denial in the trace", n)
		}
		os.Remove("/private/tmp/asbx-beat-" + tag + "-" + n)
	}
	if _, ok := lf.find(string(event.FSRead), w.root+"/out/late"); !ok {
		t.Error("what the run did last is not in the log")
	}
}

// Row 3. A run that knows the tag of another run cannot add to its record: a
// name that holds the other tag on a line of its own is left out there.
func TestIntegrationLogOtherRunsCannotInject(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	victimTmp := w.root + "/victim-tmp"
	if err := os.Mkdir(victimTmp, 0o700); err != nil {
		t.Fatal(err)
	}
	ready := w.dirs.Workspace + "/victim-ready"
	victim := exec.Command(asbx, "run", "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", w.root+"/trace", "--log", "all",
		"--policy", w.policyFile(group{Policy: ordinary}), "--", "/bin/sh", "-c", ": > "+ready+"; sleep 4")
	victim.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin", "TMPDIR=" + victimTmp}
	if err := victim.Start(); err != nil {
		t.Fatal(err)
	}
	defer victim.Wait()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			victim.Process.Kill()
			t.Fatal("the victim never started")
		}
	}
	// The attacker, in observe mode, reads the victim's tag from its profile
	// and asks for names that end with it.
	prefix := w.root + "/out/x\nSandbox: git(1) allow file-read-data "
	if err := os.MkdirAll(prefix, 0o755); err != nil {
		t.Fatal(err)
	}
	script := `tag=$(grep -ho 'message "asbx-[0-9a-f]*"' "$1"/asbx-*.sb | head -1 | cut -d'"' -f2); test -n "$tag" || exit 3
		for i in 1 2 3 4 5; do true > "$2/forged-by-other-run
$tag" 2>/dev/null; true > "$2/forged-by-other-run
$tag-rule" 2>/dev/null; done; echo "$tag"`
	attacker := exec.Command(asbx, "observe", "--workspace", w.root+"/ws2", "--out", w.root+"/trace2", "--", "/bin/sh", "-c", script, "sh", victimTmp, prefix)
	os.Mkdir(w.root+"/ws2", 0o755)
	attacker.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
	if got, err := attacker.Output(); err != nil {
		t.Fatalf("the attacker did not find the tag: %v\n%s", err, got)
	}
	if err := victim.Wait(); err != nil {
		t.Fatalf("victim: %v", err)
	}
	trace, _ := os.ReadFile(w.root + "/trace/trace.jsonl")
	data, _ := os.ReadFile(w.root + "/trace/" + accesslog.FileName)
	if bytes.Contains(trace, []byte("forged-by-other-run")) || bytes.Contains(data, []byte("forged-by-other-run")) {
		t.Error("another run added to this run's record")
	}
	lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
	if lf.footer == nil || lf.footer.Foreign == 0 {
		t.Errorf("the footer does not count the other run's reports: %+v", lf.footer)
	}
	// The attacker's own record has its attempts.
	theirs, _ := os.ReadFile(w.root + "/trace2/" + accesslog.FileName)
	if !bytes.Contains(theirs, []byte("forged-by-other-run")) {
		t.Error("the attacker's attempts are not in its own log")
	}
}

const marker = "SECRET-MARKER-5b9e"

// Row 4. The query and user information of a URL never reach the output
// directory, whichever way a request comes.
func TestIntegrationLogHoldsNoSecretOfAURL(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	pf := w.policyFile(group{Policy: strings.Replace(ordinary, "[example.com]", "[example.com, resolves-nowhere.invalid]", 1)})
	send := `use IO::Socket::INET; my ($port) = $ENV{HTTP_PROXY} =~ /:(\d+)/; my $m = $ARGV[0];
		for my $req ("GET http://user:$m\@denied.example/a?token=$m#$m HTTP/1.1\r\nHost: denied.example\r\n\r\n",
			"GET http://resolves-nowhere.invalid/b?k=$m HTTP/1.1\r\nHost: resolves-nowhere.invalid\r\n\r\n",
			"CONNECT user:$m\@denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n",
			"CONNECT resolves-nowhere.invalid:443 HTTP/1.1\r\nHost: resolves-nowhere.invalid:443\r\nProxy-Authorization: Basic $m\r\n\r\n",
			"GET http://denied.example/$m-in-path-is-logged?q=$m HTTP/1.1\r\nHost: denied.example\r\nCookie: $m\r\n\r\n",
			"GET http://resolves-nowhere.invalid?next=/account/$m HTTP/1.1\r\nHost: resolves-nowhere.invalid\r\n\r\n",
			"GET http://u:$m\@denied.example?x=/$m HTTP/1.1\r\nHost: denied.example\r\n\r\n") {
			my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $port) or die "connect: $!";
			print $s $req; my $line = <$s>; print $line; close $s; }`
	check := func(level string, wantURLs int, errOut string) {
		t.Helper()
		lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
		var urls []string
		for _, e := range lf.entries {
			if e.URL != "" {
				urls = append(urls, e.URL)
			}
		}
		if len(urls) != wantURLs {
			t.Errorf("%s: %d requests with a URL in the log, want %d: %v\n%s", level, len(urls), wantURLs, urls, errOut)
		}
		filepath.WalkDir(w.root+"/trace", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			// Host names are written in lower case.
			data, _ := os.ReadFile(path)
			data = bytes.ToLower(data)
			for _, m := range regexp.MustCompile(strings.ToLower(marker)+`[^"]*`).FindAll(data, -1) {
				if !bytes.HasPrefix(m, []byte(strings.ToLower(marker)+"-in-path-is-logged")) {
					t.Errorf("%s: %s holds %q", level, path, m)
				}
			}
			return nil
		})
	}
	for _, level := range []string{accesslog.Denied, accesslog.All} {
		os.RemoveAll(w.root + "/trace")
		_, errOut, _ := w.fakeRun(asbx, fake, "run", []string{"--policy", pf, "--log", level},
			"http http://user:"+marker+"@denied.example/c?token="+marker+"#"+marker,
			"http http://resolves-nowhere.invalid/d?token="+marker)
		check(level, 2, errOut)
		os.RemoveAll(w.root + "/trace")
		_, errOut, _ = w.run(asbx, "run", []string{"--policy", pf, "--log", level}, "/usr/bin/perl", "-e", send, marker)
		check(level, 5, errOut)
	}
}

// Row 6. asbx stopped with SIGINT or SIGTERM, not its command, still writes
// everything and the footer; stopped with SIGKILL, it leaves whole lines and
// no footer, and asbx log says so. Its helpers, log stream and the heartbeat,
// end by themselves then; the command goes on until it ends, and the profile
// file stays. The test leaves none of these behind.
func TestIntegrationLogWhenAsbxIsStopped(t *testing.T) {
	asbx, fake := binaries(t)
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGKILL} {
		t.Run(sig.String(), func(t *testing.T) {
			w := newWorld(t, fake)
			w.setup(group{Setup: []string{"write $OUT/before x", "write $OUT/after x"}})
			ready := w.dirs.Workspace + "/ready"
			// The command ends by itself after about five seconds.
			cmd := exec.Command(asbx, "run", "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", w.root+"/trace", "--policy", w.policyFile(group{Policy: ordinary}),
				"--", "/bin/sh", "-c", "trap 'cat "+w.root+"/out/after; exit 9' INT TERM; cat "+w.root+"/out/before; : > "+ready+"; n=0; while [ $n -lt 50 ]; do sleep 0.1; n=$((n+1)); done")
			cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if _, err := os.Stat(ready); err == nil {
					break
				}
				if time.Now().After(deadline) {
					syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
					t.Fatal("the command never started")
				}
			}
			time.Sleep(500 * time.Millisecond) // the log is written at least every 250 ms
			var tag string
			var helpers, command []int
			if sig == syscall.SIGKILL {
				tag, helpers, command = runOf(t, cmd.Process.Pid)
			}
			cmd.Process.Signal(sig) // asbx alone, not its group
			if sig == syscall.SIGKILL {
				cmd.Wait()
				syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				// The helpers end at once, well before the command.
				endsByItself(t, helpers, 2*time.Second)
				endsByItself(t, command, 10*time.Second)
				removeProfile(t, tag)
			} else {
				done := make(chan error, 1)
				go func() { done <- cmd.Wait() }()
				select {
				case <-done:
				case <-time.After(40 * time.Second):
					syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
					t.Fatal("asbx did not end")
				}
			}
			path := w.root + "/trace/" + accesslog.FileName
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			lf := readLog(t, path) // whole lines of JSON
			if _, ok := lf.find(string(event.FSRead), w.root+"/out/before"); !ok {
				t.Errorf("what the run did before is not in the log:\n%s", data)
			}
			shown := showLog(t, asbx, w.root+"/trace")
			if sig == syscall.SIGKILL {
				if lf.footer != nil {
					t.Error("a footer after SIGKILL")
				}
				if !strings.Contains(shown, "the log has no footer") {
					t.Errorf("asbx log does not say the footer is missing:\n%s", shown)
				}
				return
			}
			if lf.footer == nil || lf.footer.ExitCode != 9 || lf.footer.Lines != len(lf.entries) {
				t.Fatalf("footer %+v:\n%s", lf.footer, data)
			}
			if _, ok := lf.find(string(event.FSRead), w.root+"/out/after"); !ok {
				t.Errorf("what the run did after the signal is not in the log:\n%s", data)
			}
			tr, err := event.ReadFile(w.root + "/trace/trace.jsonl")
			if err != nil || tr.ExitCode != 9 {
				t.Errorf("trace: %v, %+v", err, tr)
			}
		})
	}
}

// Row 6. A signal before the command starts stops the run; the log then has
// its footer and says why.
func TestIntegrationLogSignalBeforeTheCommand(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	cmd := exec.Command(asbx, "run", "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", w.root+"/trace", "--policy", w.policyFile(group{Policy: ordinary}), "--", "/usr/bin/touch", w.dirs.Workspace+"/ran")
	cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	path := w.root + "/trace/" + accesslog.FileName
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			t.Fatal("no log")
		}
	}
	cmd.Process.Signal(syscall.SIGTERM)
	err := cmd.Wait()
	if _, statErr := os.Stat(w.dirs.Workspace + "/ran"); statErr == nil {
		t.Skip("the command had started already")
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("asbx ended with %v", err)
	}
	lf := readLog(t, path)
	if lf.footer == nil || !strings.Contains(lf.footer.Incomplete, "before the command started") {
		t.Errorf("footer %+v", lf.footer)
	}
}

// The kernel cuts a report at about 1,000 characters, and the run's tag with
// it. Under the run's directories, here a workspace whose name holds a quote
// and a backslash, the cut report is still seen, and logged as one; elsewhere
// the operation is in neither the log nor the trace.
func TestIntegrationKnownGapLongPath(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	w.dirs.Workspace = w.root + `/w "q" \b`
	if err := os.Mkdir(w.dirs.Workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	// The paths stay below the 1,024 bytes a path may have; the report, with
	// the words before it and the tag after it, is longer than the kernel
	// keeps.
	var long []string
	for _, under := range []string{w.root + "/out", w.dirs.Workspace + "/hidden", w.dirs.Workspace + "/ro"} {
		dir := pathOfLength(under, 1000, "d")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		long = append(long, dir+"/secret")
		if err := os.WriteFile(long[len(long)-1], []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A path of 850 bytes is recorded, so the run itself works.
	short := pathOfLength(w.root+"/out/short", 850, "s")
	if err := os.MkdirAll(filepath.Dir(short), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(short, []byte("x"), 0o644)
	pf := w.policyFile(group{Policy: strings.Replace(ordinary, `read: ["$FAKE"]}`, `read: ["$FAKE"], deny: ["${workspace}/hidden/**"], deny_write: ["${workspace}/ro/**"]}`, 1)})
	// Setting an extended attribute on a file that may be read but not
	// changed is reported with "path:" before the path.
	_, errOut, tr := w.run(asbx, "run", []string{"--policy", pf}, "/bin/sh", "-c", `/usr/bin/perl -e 'for (@ARGV) { open(my $f, "<", $_) and print "READ" }' "$1" "$2" "$3"; /usr/bin/xattr -w com.example.asbx v "$4"; true`, "sh", short, long[0], long[1], long[2])
	lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
	if _, ok := lf.find(string(event.FSRead), short); !ok {
		t.Fatalf("the path of 850 bytes is not in the log\n%s", errOut)
	}
	for _, p := range long[:2] {
		_, inTrace := find(tr, event.FSRead, p)
		_, inLog := lf.find(string(event.FSRead), p)
		if inTrace || inLog {
			t.Errorf("the long path %s... is recorded whole: the gap is closed, so update docs/policy-reference.md", p[:60])
		}
	}
	// The ones under the workspace are logged as cut reports, whole and as
	// denials, and counted; none is taken for another program's.
	var cut []accesslog.Entry
	read, xattr := 0, 0
	for _, e := range lf.entries {
		if e.Op != event.OpCut {
			continue
		}
		cut = append(cut, e)
		if !strings.HasSuffix(e.Target, "<…>") || e.Verdict != event.Deny || e.Kind != string(event.Platform) || e.Proc != "" {
			t.Errorf("cut report: %+v", e)
		}
		if strings.HasPrefix(e.Target, "cut Sandbox: perl(") && strings.Contains(e.Target, ") deny(1) file-read-data "+w.dirs.Workspace+"/hidden/ddd") {
			read++
		}
		if strings.HasPrefix(e.Target, "cut Sandbox: xattr(") && strings.Contains(e.Target, ") deny(1) file-write-xattr path:"+w.dirs.Workspace+"/ro/ddd") {
			xattr++
		}
	}
	if read != 1 || xattr != 1 {
		t.Errorf("%d cut reports of the read and %d of the extended attribute, want 1 each: %+v\n%s", read, xattr, cut, errOut)
	}
	n := fmt.Sprintf("the kernel cut %d reports of paths", len(cut))
	if lf.footer == nil || lf.footer.CutReports != len(cut) || lf.footer.Foreign != 0 || !strings.Contains(errOut, n) || !strings.Contains(tr.Incomplete, fmt.Sprintf("the kernel cut %d report(s)", len(cut))) {
		t.Errorf("footer %+v, trace %q\n%s", lf.footer, tr.Incomplete, errOut)
	}
}

// Another run on the same workspace names the same directories. Its reports
// are counted as another program's, and are not this run's entries.
func TestIntegrationLogOtherRunOnTheSameWorkspace(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	pf := w.policyFile(group{Policy: strings.Replace(ordinary, `read: ["$FAKE"]}`, `read: ["$FAKE"], deny: ["${workspace}/hidden/**"]}`, 1)})
	os.MkdirAll(w.dirs.Workspace+"/hidden", 0o755)
	os.WriteFile(w.dirs.Workspace+"/hidden/secret", []byte("x"), 0o644)
	ready, done := w.dirs.Workspace+"/ready", w.dirs.Workspace+"/done"
	first := exec.Command(asbx, "run", "--workspace", w.dirs.Workspace, "--tmp", w.dirs.Tmp, "--out", w.root+"/first", "--policy", pf,
		"--", "/bin/sh", "-c", "true > "+ready+"; n=0; while [ ! -e "+done+" ] && [ $n -lt 200 ]; do sleep 0.05; n=$((n+1)); done")
	first.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
	var firstErr bytes.Buffer
	first.Stderr = &firstErr
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			first.Process.Kill()
			t.Fatal("the first run never started")
		}
	}
	_, errOut, _ := w.run(asbx, "run", []string{"--policy", pf}, "/bin/sh", "-c", "cat "+w.dirs.Workspace+"/hidden/secret; cat "+w.dirs.Workspace+"/hidden/secret2; true > "+done)
	first.Wait()
	second := readLog(t, w.root+"/trace/"+accesslog.FileName)
	if _, ok := second.find(string(event.FSRead), w.dirs.Workspace+"/hidden/secret"); !ok {
		t.Fatalf("the second run's denial is not in its log\n%s", errOut)
	}
	lf := readLog(t, w.root+"/first/"+accesslog.FileName)
	for _, e := range lf.entries {
		if strings.Contains(e.Target, "/hidden/") {
			t.Errorf("the first run logged the second's report: %+v", e)
		}
	}
	if lf.footer == nil || lf.footer.Foreign == 0 || lf.footer.CutReports != 0 {
		t.Errorf("first run's footer: %+v\n%s", lf.footer, firstErr.String())
	}
}

// Row 3. A program that writes a report of its own to the system log, with
// the tag of its run, adds nothing to the log: only the kernel's reports are
// read.
func TestIntegrationLogReportsCannotBeForged(t *testing.T) {
	cc, err := exec.LookPath("/usr/bin/cc")
	if err != nil {
		t.Skip("needs a C compiler")
	}
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	src := w.dirs.Workspace + "/forge.c"
	w.setup(group{Setup: []string{"write " + src + ` '#include <os/log.h>
int main(int c, char **v) { os_log(OS_LOG_DEFAULT, "Sandbox: node(1) allow file-read-data /forged/secret\n%{public}s", v[1]); }'`}})
	if out, err := exec.Command(cc, "-o", w.dirs.Workspace+"/Sandbox", src).CombinedOutput(); err != nil {
		t.Skipf("cannot compile: %v\n%s", err, out)
	}
	tmp := w.root + "/asbx-tmp"
	os.Mkdir(tmp, 0o700)
	script := `tag=$(grep -ho 'message "asbx-[0-9a-f]*"' "$1"/asbx-*.sb | head -1 | cut -d'"' -f2); test -n "$tag" || exit 3; ./Sandbox "$tag"; ./Sandbox "$tag-rule"`
	for _, level := range []string{"observe", accesslog.All} {
		args := []string{"observe"}
		if level == accesslog.All {
			// In run mode the tag can be read only when a policy allows
			// reading asbx's temporary directory; this one does.
			pf := w.policyFile(group{Policy: strings.Replace(ordinary, `read: ["$FAKE"]`, `read: ["$FAKE", "`+tmp+`/**"]`, 1)})
			args = []string{"run", "--policy", pf, "--log", "all"}
		}
		cmd := exec.Command(asbx, append(args, "--workspace", w.dirs.Workspace, "--out", w.root+"/trace", "--", "/bin/sh", "-c", script, "sh", tmp)...)
		cmd.Dir = w.dirs.Workspace
		cmd.Env = []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin", "TMPDIR=" + tmp}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: the forger did not find the tag of the run: %v\n%s", level, err, out)
		}
		data, err := os.ReadFile(w.root + "/trace/" + accesslog.FileName)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("/forged/secret")) {
			t.Errorf("%s: a program added an entry to its own log", level)
		}
		readLog(t, w.root+"/trace/"+accesslog.FileName)
	}
}

// pathOfLength makes a path of about n bytes below base, of names of at most
// 100 bytes.
func pathOfLength(base string, n int, c string) string {
	for len(base)+1 < n {
		base += "/" + strings.Repeat(c, min(100, n-len(base)-1))
	}
	return base
}

// runOf returns the tag of the run of an asbx, from the arguments of its log
// stream, its helpers (log stream and the heartbeat), and its command.
func runOf(t *testing.T, asbx int) (tag string, helpers, command []int) {
	t.Helper()
	out, err := exec.Command("/bin/ps", "-A", "-o", "pid=,ppid=,command=").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range strings.Split(string(out), "\n") {
		f := strings.Fields(row)
		if len(f) < 3 || f[1] != strconv.Itoa(asbx) {
			continue
		}
		pid, _ := strconv.Atoi(f[0])
		switch m := regexp.MustCompile(`CONTAINS "(asbx-[0-9a-f]+)"`).FindStringSubmatch(row); {
		case m != nil:
			tag = m[1]
			helpers = append(helpers, pid)
		case strings.Contains(row, "asbx-beat-"):
			helpers = append(helpers, pid)
		default:
			command = append(command, pid)
		}
	}
	if tag == "" || len(helpers) != 2 || len(command) != 1 {
		t.Fatalf("not the processes of a run among those of asbx %d: helpers %v, command %v\n%s", asbx, helpers, command, out)
	}
	return tag, helpers, command
}

// endsByItself checks that processes of an asbx killed with SIGKILL end in the
// time given. One still there after that is stopped, if its parent is still
// the one an orphan gets.
func endsByItself(t *testing.T, pids []int, wait time.Duration) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for _, pid := range pids {
		for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if syscall.Kill(pid, 0) == nil {
			out, _ := exec.Command("/bin/ps", "-o", "ppid=,command=", "-p", strconv.Itoa(pid)).Output()
			t.Errorf("process %d of the killed asbx is still there after %v: %s", pid, wait, out)
			if f := strings.Fields(string(out)); len(f) > 0 && f[0] == "1" {
				syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	}
}

// removeProfile removes the profile file a killed asbx left, found by its
// run's tag.
func removeProfile(t *testing.T, tag string) {
	t.Helper()
	profiles, _ := filepath.Glob(filepath.Join(os.TempDir(), "asbx-*.sb"))
	more, _ := filepath.Glob("/private/tmp/asbx-*.sb")
	removed := 0
	for _, p := range append(profiles, more...) {
		if data, err := os.ReadFile(p); err == nil && bytes.Contains(data, []byte(`"`+tag+`"`)) && os.Remove(p) == nil {
			removed++
		}
	}
	if removed != 1 {
		t.Errorf("%d profile files of run %s, want the one left by the killed asbx", removed, tag)
	}
}
