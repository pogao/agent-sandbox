package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/backend"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/netproxy"
	"github.com/pogao/agent-sandbox/internal/policy"
)

func TestLogLevel(t *testing.T) {
	for _, c := range []struct {
		flag  string
		allow bool
		want  string
	}{
		{"", false, accesslog.Denied}, {"", true, accesslog.All}, {"all", true, accesslog.All}, {"denied", false, accesslog.Denied}, {"all", false, accesslog.All},
	} {
		if got, err := logLevel(c.flag, c.allow); err != nil || got != c.want {
			t.Errorf("--log %q --report-allows=%v: %q, %v; want %q", c.flag, c.allow, got, err, c.want)
		}
	}
	for _, c := range []struct {
		flag  string
		allow bool
	}{{"denied", true}, {"everything", false}} {
		if _, err := logLevel(c.flag, c.allow); err == nil {
			t.Errorf("--log %q --report-allows=%v is accepted", c.flag, c.allow)
		}
	}
}

// testLog opens the log of a session with a policy, as execute does.
func testLog(t *testing.T, mode backend.Mode, text string, anonymous bool) (*accessLog, sandbox, string) {
	t.Helper()
	sb := newSandbox(t)
	p, err := resolve(&policy.Document{}, sb.dirs) // what observe uses
	sb.must(err)
	if text != "" {
		p = sb.load(sb.write(sb.dirs.Workspace+"/policy.yaml", text))
	}
	s := &session{dirs: sb.dirs, out: canon(t.TempDir()), anonymous: anonymous}
	l, err := s.openAccessLog(mode, p, accesslog.All, "hash")
	if err != nil {
		t.Fatal(err)
	}
	l.ports([]int{50000}, nil, true)
	return l, sb, s.out + "/" + accesslog.FileName
}

func entriesOf(t *testing.T, path string) []accesslog.Entry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []accesslog.Entry
	rows := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	for _, row := range rows[1 : len(rows)-1] {
		var e accesslog.Entry
		if err := json.Unmarshal(row, &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

// Each line names what Decide names for its event, and says when Decide
// disagrees with what happened. Decide is asked once for each distinct event.
func TestLogSaysWhatDecided(t *testing.T) {
	l, sb, path := testLog(t, backend.Enforce, "version: 0\nextends: [base]\nfilesystem: {write: ['${workspace}/**'], deny: ['${workspace}/secret/**']}\nnetwork: {allow: [example.com]}\n", false)
	ws, home := sb.dirs.Workspace, sb.dirs.Home
	now := time.Now()
	for _, r := range []event.Record{
		{RawOp: "file-read-data", Arg: home + "/.ssh/id_ed25519", Verdict: event.Deny, Proc: "git", PID: 1},
		{RawOp: "file-read-data", Arg: ws + "/secret/k", Verdict: event.Deny, Proc: "cat", PID: 2},
		{RawOp: "file-write-data", Arg: ws + "/a.go", Verdict: event.Allow, Proc: "go", PID: 3},
		{RawOp: "file-write-data", Arg: ws + "/a.go", Verdict: event.Allow, Proc: "go", PID: 3, Count: 4},
		{RawOp: "file-read-data", Arg: ws + "/b.go", Verdict: event.Deny, Proc: "go", PID: 3},
		{RawOp: "file-read-data", Arg: "/srv/x", Verdict: event.Deny, Proc: "go", PID: 3},
		{RawOp: "mach-lookup", Arg: "com.apple.x", Verdict: event.Deny, Proc: "go", PID: 3},
	} {
		l.kernel(now, r)
	}
	l.proxy(accesslog.Entry{Src: accesslog.Proxy, Kind: "net.connect", Target: "example.com:443", Verdict: event.Allow, Op: event.OpProxyConnect, Conn: 1})
	l.proxy(accesslog.Entry{Src: accesslog.Proxy, Kind: accesslog.KindClose, Target: "example.com:443", Conn: 1, Sent: 10})
	l.proxy(accesslog.Entry{Src: accesslog.Proxy, Kind: accesslog.KindHTTP, Target: "other.example:80", Verdict: event.Deny, Op: event.OpProxyConnect, Conn: 2})
	l.proxy(accesslog.Entry{Src: accesslog.Proxy, Kind: "net.connect", Target: "api.openai.com:443", Verdict: event.Deny, Op: event.OpProxyPaid, Conn: 3})
	l.proxy(accesslog.Entry{Src: accesslog.Proxy, Kind: "net.connect", Target: "rebind.example:443", Verdict: event.Deny, Op: event.OpProxyLocal, Conn: 4})
	l.proxy(accesslog.Entry{Src: accesslog.Proxy, Kind: "net.connect", Target: "example.com:443", Verdict: event.Deny, Op: event.OpProxyHandshake, Conn: 5, Handshake: "the server name is another host", ServerName: "other.example"})
	if n := len(l.decided); n != 11 {
		t.Errorf("Decide was asked %d times for 11 distinct events", n)
	}
	if line := l.close(&backend.Result{}, nil); !strings.Contains(line, "13 entries in the access log, 9 of them denied, 1 where the sandbox did not do what the policy says (please report this): "+path) {
		t.Errorf("the last line: %q", line)
	}
	got := entriesOf(t, path)
	want := []struct{ by, rule, origin string }{
		{"sensitive list", "floor ~/.ssh/**", "built-in sensitive list"},
		{"rule", "filesystem.deny ${workspace}/secret/**", ws + "/policy.yaml:3:49"},
		{"rule", "filesystem.write ${workspace}/**", ws + "/policy.yaml:3:22"},
		{"rule", "filesystem.write ${workspace}/**", ws + "/policy.yaml:3:22"},
		{"rule", "filesystem.write ${workspace}/**", ws + "/policy.yaml:3:22"},
		{"no rule", "", ""},
		{"baseline", "", ""},
		{"rule", "network.allow example.com", ws + "/policy.yaml:4:19"},
		{"", "", ""},
		{"no rule", "", ""},
		{"sensitive list", "floor paid model providers", "built-in cost guard"},
		{"local address", "", ""},
		{"handshake check", "", ""},
	}
	if len(got) != len(want) {
		t.Fatalf("%d entries, want %d", len(got), len(want))
	}
	for i, w := range want {
		e := got[i]
		if e.By != w.by || e.Rule != w.rule || e.Origin != w.origin {
			t.Errorf("entry %d (%s %s): by %q rule %q origin %q; want %q %q %q", i, e.Kind, e.Target, e.By, e.Rule, e.Origin, w.by, w.rule, w.origin)
		}
		// Only the refused read the policy allows differs.
		if e.Differs != (i == 4) {
			t.Errorf("entry %d (%s %s %s): differs %v", i, e.Kind, e.Target, e.Verdict, e.Differs)
		}
	}
	if got[3].Count != 4 || got[2].Count != 0 || got[0].Proc != "git" || got[0].PID != 1 || got[0].Op != "file-read-data" || !got[0].T.Equal(now) {
		t.Errorf("kernel fields: %+v %+v", got[0], got[3])
	}
	if c := l.w.Counts(); c.Differs != 1 {
		t.Errorf("the footer counts %d lines that differ", c.Differs)
	}
}

// In observe mode the policy holds only what every mode denies; the rest of
// what observe refuses is its own, and what it allows names nothing.
func TestLogInObserveMode(t *testing.T) {
	l, sb, path := testLog(t, backend.Observe, "", false)
	now := time.Now()
	for _, r := range []event.Record{
		{RawOp: "file-read-data", Arg: "/srv/x", Verdict: event.Allow},
		{RawOp: "file-write-create", Arg: "/srv/x", Verdict: event.Deny},
		{RawOp: "file-read-data", Arg: sb.dirs.Home + "/.aws/credentials", Verdict: event.Deny},
		{RawOp: "file-read-data", Arg: sb.dirs.Home + "/.config/gh/hosts.yml", Verdict: event.Deny},
	} {
		l.kernel(now, r)
	}
	l.proxy(accesslog.Entry{Kind: string(event.NetConnect), Target: "pastebin.com:443", Verdict: event.Allow, Op: event.OpProxyConnect})
	l.proxy(accesslog.Entry{Kind: string(event.NetConnect), Target: "example.com:443", Verdict: event.Allow, Op: event.OpProxyConnect})
	l.close(&backend.Result{}, nil)
	got := entriesOf(t, path)
	if got[0].By != "" || got[0].Differs || got[1].By != "observe" || got[1].Differs || got[2].By != "sensitive list" {
		t.Errorf("observe: %+v", got)
	}
	if got[3].By != "guarded list" || !strings.HasPrefix(got[3].Rule, "guarded ~/.config/gh") {
		t.Errorf("a refused read of a guarded place: %+v", got[3])
	}
	if got[4].Receiver != "a paste site" || got[5].Receiver != "" {
		t.Errorf("receivers: %+v, %+v", got[4], got[5])
	}
	if text := got[4].Text(event.Homes{}); !strings.Contains(text, "RECEIVER: a paste site") {
		t.Errorf("asbx log does not mark it: %s", text)
	}
}

// What --anonymous hides is its refusal, not the policy's.
func TestLogAnonymous(t *testing.T) {
	l, _, path := testLog(t, backend.Enforce, "version: 0\nextends: [base]\nfilesystem: {read: ['/Users/**']}\n", true)
	l.kernel(time.Now(), event.Record{RawOp: "file-read-data", Arg: "/Users", Verdict: event.Deny})
	l.close(&backend.Result{}, nil)
	if got := entriesOf(t, path); got[0].By != "--anonymous" || got[0].Differs {
		t.Errorf("anonymous: %+v", got[0])
	}
}

// The cache of decisions is bounded however many distinct names a run uses,
// and keeps no name longer than an entry keeps.
func TestDecisionCacheIsBounded(t *testing.T) {
	l, sb, _ := testLog(t, backend.Enforce, "version: 0\nextends: [base]\n", false)
	for i := range maxDecided + 10 {
		l.kernel(time.Now(), event.Record{RawOp: "file-read-data", Arg: fmt.Sprintf("%s/f%d", sb.dirs.Workspace, i), Verdict: event.Deny})
		if len(l.decided) > maxDecided {
			t.Fatalf("%d decisions kept", len(l.decided))
		}
	}
	before := len(l.decided)
	l.proxy(accesslog.Entry{Src: accesslog.Proxy, Kind: "net.connect", Target: strings.Repeat("a", 100000) + ".example:443", Verdict: event.Deny, Op: event.OpProxyConnect})
	if len(l.decided) != before {
		t.Error("a long name was kept in the cache")
	}
	l.close(&backend.Result{}, nil)
}

// A report that could not be read is counted in the footer and named in the
// run's last line, since a filter on a kind or a program does not show it.
func TestLogCountsUnparsedReports(t *testing.T) {
	l, sb, path := testLog(t, backend.Enforce, "", false)
	l.kernel(time.Now(), event.Record{RawOp: event.OpUnparsed, Arg: "Sandbox: a(1) allow x y(55) deny(1) file-read-data /secret", Verdict: event.Deny, Count: 1})
	l.kernel(time.Now(), event.Record{RawOp: "file-read-data", Arg: sb.dirs.Workspace + "/a", Verdict: event.Allow, Proc: "cat", PID: 5})
	line := l.close(&backend.Result{}, nil)
	if !strings.Contains(line, "; 1 report could not be read and is shown as unparsed") {
		t.Errorf("last line: %s", line)
	}
	data, _ := os.ReadFile(path)
	rows := strings.Split(strings.TrimSpace(string(data)), "\n")
	var f accesslog.Footer
	json.Unmarshal([]byte(rows[len(rows)-1]), &f)
	if f.Unparsed != 1 || f.Lines != 2 {
		t.Errorf("footer: %+v", f)
	}
}

// A tunnel still open when the run ends gets its closing line, with the bytes
// that went through it, before the footer; what had not ended is counted.
func TestLogGetsTheLastLinesOfOpenTunnels(t *testing.T) {
	l, _, path := testLog(t, backend.Enforce, "", false)
	host, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	hold := make(chan struct{})
	defer close(hold)
	go func() {
		c, err := host.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.ReadFull(c, make([]byte, 5))
		io.WriteString(c, "world!")
		<-hold
	}()
	p, err := netproxy.Start(netproxy.Config{Log: l.proxy, AllowLiteral: func(string) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", host.Addr())
	br := bufio.NewReader(c)
	if line, _ := br.ReadString('\n'); !strings.Contains(line, "200") {
		t.Fatalf("CONNECT answered %q", line)
	}
	br.ReadString('\n')
	io.WriteString(c, "hello")
	io.ReadFull(br, make([]byte, 6))

	l.closeProxy(p)
	line := l.close(&backend.Result{}, nil)
	var closed *accesslog.Entry
	for _, e := range entriesOf(t, path) {
		if e.Kind == accesslog.KindClose {
			closed = &e
		}
	}
	if closed == nil || closed.Sent != 5 || closed.Received != 6 {
		t.Errorf("closing line: %+v", closed)
	}
	if strings.Contains(line, "had not ended") {
		t.Errorf("last line: %s", line)
	}
}

// The footer and the run's last line count the requests of the proxy that had
// not ended when the log was closed.
func TestLogCountsOpenProxyRequests(t *testing.T) {
	l, _, path := testLog(t, backend.Enforce, "", false)
	l.proxyOpen = 2
	line := l.close(&backend.Result{}, nil)
	if !strings.Contains(line, "; 2 requests of the proxy had not ended when the log was closed") {
		t.Errorf("last line: %s", line)
	}
	data, _ := os.ReadFile(path)
	rows := strings.Split(strings.TrimSpace(string(data)), "\n")
	var f accesslog.Footer
	json.Unmarshal([]byte(rows[len(rows)-1]), &f)
	if f.ProxyOpen != 2 || !strings.Contains(f.Text(event.Homes{}), "2 requests of the proxy had not ended") {
		t.Errorf("footer: %+v", f)
	}
}

// When asbx stops early after the run, the footer keeps what the trace says as
// well as why asbx stopped.
func TestLogKeepsBothReasonsForIncomplete(t *testing.T) {
	l, _, path := testLog(t, backend.Enforce, "", false)
	l.close(&backend.Result{Incomplete: "the system log reported 2 gaps"}, errors.New("cannot write the trace"))
	data, _ := os.ReadFile(path)
	rows := strings.Split(strings.TrimSpace(string(data)), "\n")
	var f accesslog.Footer
	json.Unmarshal([]byte(rows[len(rows)-1]), &f)
	if f.Incomplete != "the system log reported 2 gaps; asbx stopped early: cannot write the trace" {
		t.Errorf("incomplete: %q", f.Incomplete)
	}
}

// Nothing is known to have decided a report that was not read, or that the
// kernel cut: its entry names nothing, in the file and in asbx log.
func TestLogNamesNothingForReportsNotRead(t *testing.T) {
	l, sb, path := testLog(t, backend.Enforce, "", false)
	l.kernel(time.Now(), event.Record{RawOp: event.OpUnparsed, Arg: "Sandbox: a(1) allow x y(55) deny(1) file-read-data /secret", Verdict: event.Deny, Count: 1})
	l.kernel(time.Now(), event.Record{RawOp: event.OpCut, Arg: "Sandbox: cp(55) allow file-write-data " + sb.dirs.Workspace + "/ddd<…>", Verdict: event.Deny, Count: 1})
	l.kernel(time.Now(), event.Record{RawOp: "file-read-data", Arg: "/secret", Verdict: event.Deny, Proc: "cat", PID: 5})
	l.close(&backend.Result{}, nil)
	got := entriesOf(t, path)
	if len(got) != 3 {
		t.Fatalf("%d entries", len(got))
	}
	for _, e := range got[:2] {
		if e.By != "" || e.Rule != "" || e.Origin != "" || e.Differs {
			t.Errorf("%s: %+v", e.Op, e)
		}
		if text := e.Text(event.Homes{}); strings.Contains(text, " by ") {
			t.Errorf("asbx log: %s", text)
		}
	}
	if got[2].By == "" {
		t.Errorf("a report that was read names what decided it: %+v", got[2])
	}
}

// The run's last line about watched files names each path as asbx log would,
// whatever it holds, says how many there are, and stays one line.
func TestWatchedLine(t *testing.T) {
	d := policy.Dirs{Workspace: "/w/proj", Home: "/h", RealHome: "/h", Tmp: "/t"}
	var w watchedPaths
	if got := w.line(d, "/o", false); got != "" {
		t.Errorf("nothing watched: %q", got)
	}
	names := []string{"Makefile", "a/AGENTS.md", "new\nline/CLAUDE.md", "esc\x1b[2J/Makefile", "bidi\u202egnp/AGENTS.md", "del\x7f/package.json", "cr\r/Makefile"}
	for _, n := range names {
		w.add(d.Workspace + "/" + n)
		w.add(d.Workspace + "/" + n) // once each
	}
	w.add("/t/build/Makefile")
	got := w.line(d, "/o/run 1", false)
	if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") {
		t.Fatalf("not one line: %q", got)
	}
	for _, r := range strings.TrimSuffix(got, "\n") {
		if !unicode.IsPrint(r) {
			t.Errorf("the line holds %q: %q", r, got)
		}
	}
	for _, want := range []string{"asbx: the run changed 8 files that other programs act on later: Makefile, a/AGENTS.md, ", `"new\nline/CLAUDE.md"`, `"esc\x1b[2J/Makefile"`,
		`"bidi\u202egnp/AGENTS.md"`, `"del\x7f/package.json"`, `"cr\r/Makefile"`, "${tmp}/build/Makefile", `; asbx log --watched "/o/run 1" lists them`} {
		if !strings.Contains(got, want) {
			t.Errorf("the line lacks %s: %s", want, got)
		}
	}
	for i := 0; i < maxWatched+5; i++ {
		w.add(fmt.Sprintf("%s/m%d/Makefile", d.Workspace, i))
	}
	if got := w.line(d, "/o", false); !strings.Contains(got, "changed more than 1000 files") || !strings.Contains(got, "m1/Makefile, and more;") || strings.Contains(got, "m2/") {
		t.Errorf("many: %s", got)
	}
	var one watchedPaths
	one.add("/w/proj/AGENTS.md")
	if got := one.line(d, "/o", false); got != "asbx: the run changed 1 file that other programs act on later: AGENTS.md; asbx log --watched /o lists them\n" {
		t.Errorf("one: %q", got)
	}
	// When the kernel lost reports, the count is a floor and the list may lack some.
	if got := one.line(d, "/o", true); got != "asbx: the run changed at least 1 file that other programs act on later: AGENTS.md; some reports of the kernel were lost, so the list may lack some; asbx log --watched /o lists them\n" {
		t.Errorf("lossy: %q", got)
	}
}

// When the kernel lost reports, the line about watched files says that its
// list may lack some.
func TestWatchedLineWhenReportsWereLost(t *testing.T) {
	for _, c := range []struct {
		res   backend.Result
		lossy bool
	}{
		{backend.Result{}, false},
		{backend.Result{HeartbeatsLost: 1}, true},
		{backend.Result{Incomplete: "the system log reported 2 gaps"}, true},
	} {
		l, sb, _ := testLog(t, backend.Enforce, "version: 0\nextends: [base]\nfilesystem: {write: ['${workspace}/**'], watch_write: ['${workspace}/Makefile']}\n", false)
		l.kernel(time.Now(), event.Record{RawOp: "file-write-create", Arg: sb.dirs.Workspace + "/Makefile", Verdict: event.Allow, Proc: "sh", PID: 5})
		line := l.close(&c.res, nil)
		if !strings.Contains(line, "changed ") || strings.Contains(line, "may lack some") != c.lossy {
			t.Errorf("%+v: %s", c.res, line)
		}
	}
}
