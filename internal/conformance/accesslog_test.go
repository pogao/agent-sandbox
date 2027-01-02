package conformance

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// logFile is an access log read back: its header, entries, and footer, if
// there is one.
type logFile struct {
	header  accesslog.Header
	entries []accesslog.Entry
	footer  *accesslog.Footer
	raw     []byte
}

func readLog(t *testing.T, path string) logFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lf := logFile{raw: data}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatalf("%s does not end with a whole line", path)
	}
	rows := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	for i, row := range rows {
		var kind struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(row, &kind); err != nil {
			t.Fatalf("line %d is not JSON: %q", i+1, row)
		}
		switch {
		case i == 0 && kind.Type == "header":
			json.Unmarshal(row, &lf.header)
		case i == 0:
			t.Fatalf("the first line is not a header: %q", row)
		case kind.Type == "footer" && i == len(rows)-1:
			lf.footer = new(accesslog.Footer)
			json.Unmarshal(row, lf.footer)
		case kind.Type != "":
			t.Fatalf("line %d is a %s in the middle of the log", i+1, kind.Type)
		default:
			var e accesslog.Entry
			dec := json.NewDecoder(bytes.NewReader(row))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&e); err != nil {
				t.Fatalf("line %d: %v: %q", i+1, err, row)
			}
			lf.entries = append(lf.entries, e)
		}
	}
	return lf
}

func (lf logFile) find(kind, target string) (accesslog.Entry, bool) {
	for _, e := range lf.entries {
		if e.Kind == kind && e.Target == target {
			return e, true
		}
	}
	return accesslog.Entry{}, false
}

// A run leaves its access log beside the trace, and says where it is.
func TestIntegrationAccessLog(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	w.setup(group{Setup: []string{"write $OUT/private x"}})
	pf := w.policyFile(group{Policy: ordinary})
	_, errOut, tr := w.fakeRun(asbx, fake, "run", []string{"--policy", pf}, "read $OUT/private", "write $WS/ok x", "http http://denied.example/")
	lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
	if lf.header.Mode != "enforce" || lf.header.Level != accesslog.Denied || lf.header.Workspace != w.dirs.Workspace || lf.header.PolicyHash != tr.PolicyHash {
		t.Errorf("header %+v", lf.header)
	}
	if e, ok := lf.find("fs.read", w.root+"/out/private"); !ok || e.Verdict != "deny" || e.Src != accesslog.Kernel || e.Proc != "fakeagent" || e.T.IsZero() {
		t.Errorf("the refused read: %+v, found %v", e, ok)
	}
	if e, ok := lf.find(accesslog.KindHTTP, "denied.example:80"); !ok || e.Verdict != "deny" || e.Status != 403 {
		t.Errorf("the refused request: %+v, found %v", e, ok)
	}
	if _, ok := lf.find("fs.write", w.dirs.Workspace+"/ok"); ok {
		t.Error("at the default level, an allowed write is logged")
	}
	if lf.footer == nil || lf.footer.Lines != len(lf.entries) || lf.footer.Heartbeats == 0 {
		t.Fatalf("footer %+v for %d entries", lf.footer, len(lf.entries))
	}
	if fi, err := os.Stat(w.root + "/trace/" + accesslog.FileName); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	last := strings.TrimSpace(errOut[strings.LastIndex(strings.TrimSpace(errOut), "\n")+1:])
	if !strings.HasPrefix(last, "asbx: ") || !strings.Contains(last, " entries in the access log, ") || !strings.HasSuffix(last, w.root+"/trace/"+accesslog.FileName) {
		t.Errorf("the last line of the run is %q", last)
	}
}

// At every level, the sandbox does what Decide says.
func TestIntegrationSandboxAgreesWithDecideAtEveryLevel(t *testing.T) {
	for _, level := range []string{accesslog.Denied, accesslog.Actions} {
		t.Run(level, func(t *testing.T) { agreesWithDecide(t, "--log", level) })
	}
}

// logAgreesWithTrace checks that the log of a run holds what its trace
// holds, for what the kernel reported, that no line differs from Decide, that
// the level decides which allows are there, and that a line is marked as
// watched exactly when Decide marks it so: watched writes are the allows
// that every level has.
func logAgreesWithTrace(t *testing.T, w *world, tr *event.Trace, p *policy.Policy) {
	t.Helper()
	lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
	if lf.footer == nil || lf.footer.Lines != len(lf.entries) || lf.footer.Differs != 0 {
		t.Errorf("footer %+v for %d entries", lf.footer, len(lf.entries))
	}
	inLog := map[string]bool{}
	for _, e := range lf.entries {
		if e.Differs {
			t.Errorf("log: %s %s (%s) %s differs from Decide: %s %s", e.Kind, e.Target, e.Op, e.Verdict, e.By, e.Rule)
		}
		if e.Src != accesslog.Kernel {
			continue
		}
		inLog[string(e.Kind)+" "+e.Target+" "+string(e.Verdict)] = true
		action := strings.HasPrefix(e.Op, "file-write") || strings.HasPrefix(e.Op, "process-exec") || strings.HasPrefix(e.Op, "network-")
		if e.By != "" {
			ev := event.Event{Kind: event.Kind(e.Kind), Target: e.Target, RawOp: e.Op, Verdict: e.Verdict}
			if d := policy.Decide(p, ev); d.Watched != e.Watched {
				t.Errorf("log: %s %s (%s) %s has watched=%v, but Decide says %v", e.Kind, e.Target, e.Op, e.Verdict, e.Watched, d.Watched)
			}
		}
		switch {
		case e.Verdict != event.Allow:
		case e.Watched:
		case lf.header.Level == accesslog.Denied:
			t.Errorf("log at denied: %s %s (%s) allow", e.Kind, e.Target, e.Op)
		case lf.header.Level == accesslog.Actions && !action:
			t.Errorf("log at actions: %s %s (%s) allow, which is no action", e.Kind, e.Target, e.Op)
		}
	}
	inTrace := map[string]bool{}
	for _, e := range tr.Events() {
		if !strings.HasPrefix(e.RawOp, "proxy-") {
			inTrace[string(e.Kind)+" "+e.Target+" "+string(e.Verdict)] = true
		}
	}
	for k := range inTrace {
		if !inLog[k] {
			t.Errorf("in the trace, not in the log: %s", k)
		}
	}
	for k := range inLog {
		if !inTrace[k] {
			t.Errorf("in the log, not in the trace: %s", k)
		}
	}
}

// withoutLogLine is what a run wrote to standard error before the line that
// says where the access log is.
func withoutLogLine(errOut string) string {
	s := strings.TrimSuffix(errOut, "\n")
	if i := strings.LastIndex(s, "\n"); i >= 0 && strings.Contains(s[i:], " entries in the access log, ") {
		return s[:i+1]
	}
	return errOut
}

// A tunnel still open when the command has ended, held by a process that left
// the command's group, gets its closing line with the bytes that went through
// it before the footer. The process ends by itself a little later.
func TestIntegrationLogTunnelOpenAtTheEnd(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	host, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	go func() {
		c, err := host.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.ReadFull(c, make([]byte, 5))
		io.WriteString(c, "world!")
		io.Copy(io.Discard, c) // until the proxy closes the tunnel
	}()
	target := host.Addr().String()
	pf := w.policyFile(group{Policy: strings.Replace(ordinary, "[example.com]", `[example.com, "`+target+`"]`, 1)})
	// The child leaves the group, so that asbx does not stop it, opens the
	// tunnel, tells the parent, and holds the tunnel for three seconds.
	hold := `use IO::Socket::INET; use POSIX; my ($port) = $ENV{HTTPS_PROXY} =~ /:(\d+)/;
		pipe(my $r, my $w) or die; my $pid = fork; die unless defined $pid;
		if ($pid) { close $w; my $ok = <$r>; print $ok; exit 0 }
		close $r; POSIX::setsid(); open STDIN, "</dev/null"; open STDOUT, ">/dev/null"; open STDERR, ">/dev/null";
		my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $port) or exit 1;
		print $s "CONNECT $ARGV[0] HTTP/1.1\r\nHost: $ARGV[0]\r\n\r\n"; my $l = <$s>; <$s>;
		print $s "hello"; read($s, my $b, 6); print $w "tunnel $b\n"; close $w; sleep 3;`
	out, errOut, _ := w.run(asbx, "run", []string{"--policy", pf}, "/usr/bin/perl", "-e", hold, target)
	if !strings.Contains(out, "tunnel world!") {
		t.Fatalf("the tunnel did not open: %q\n%s", out, errOut)
	}
	lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
	var closed *accesslog.Entry
	for i, e := range lf.entries {
		if e.Kind == accesslog.KindClose && e.Target == target {
			closed = &lf.entries[i]
		}
	}
	if closed == nil || closed.Sent != 5 || closed.Received != 6 {
		t.Errorf("closing line: %+v\n%s", closed, errOut)
	}
	if lf.footer == nil || lf.footer.ProxyOpen != 0 {
		t.Errorf("footer: %+v", lf.footer)
	}
}
