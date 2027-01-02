package accesslog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pogao/agent-sandbox/internal/event"
)

func fast(t *testing.T) {
	t.Helper()
	old := flushEvery
	flushEvery = 10 * time.Millisecond
	t.Cleanup(func() { flushEvery = old })
}

// lines reads a log back, one decoded object per line.
func lines(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		t.Fatalf("the log ends inside a line: %q", data[max(0, len(data)-80):])
	}
	var out []map[string]any
	for _, l := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		var m map[string]any
		if err := json.Unmarshal(l, &m); err != nil {
			t.Fatalf("not JSON: %q: %v", l, err)
		}
		out = append(out, m)
	}
	return out
}

func TestWriterHeaderEntriesFooter(t *testing.T) {
	fast(t)
	path := filepath.Join(t.TempDir(), FileName)
	w, err := Create(path, Header{Mode: "enforce", Level: Denied, Workspace: "/w"})
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", fi.Mode(), err)
	}
	if got := lines(t, path); len(got) != 1 || got[0]["type"] != "header" || got[0]["schema"] != float64(Schema) || got[0]["level"] != Denied {
		t.Fatalf("before the run, the file holds %v", got)
	}
	w.Add(Entry{Kind: "fs.read", Target: "/a", Verdict: event.Deny, Differs: true})
	w.Add(Entry{Kind: "fs.write", Target: "/b", Verdict: event.Allow})
	// A reader sees an entry soon after it came, long before the end.
	for deadline := time.Now().Add(2 * time.Second); len(lines(t, path)) < 3; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the entries were not written while the run goes")
		}
	}
	if err := w.Close(Footer{ExitCode: 3, Heartbeats: 10, HeartbeatsLost: 1, Incomplete: "lost some"}); err != nil {
		t.Fatal(err)
	}
	w.Add(Entry{Kind: "fs.read", Target: "/late"})
	got := lines(t, path)
	if len(got) != 4 {
		t.Fatalf("%d lines, want header, 2 entries, footer: %v", len(got), got)
	}
	f := got[3]
	if f["type"] != "footer" || f["lines"] != float64(2) || f["denied"] != float64(1) || f["differs"] != float64(1) || f["exit_code"] != float64(3) || f["heartbeats_lost"] != float64(1) || f["incomplete"] != "lost some" {
		t.Errorf("footer %v", f)
	}
	if got[1]["target"] != "/a" || got[2]["target"] != "/b" {
		t.Errorf("order: %v", got[1:3])
	}
}

// The log is made afresh and never through a link: a link planted at its
// place is replaced, and what it leads to stays as it was.
func TestCreateIsExclusiveAndFollowsNoLink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("keep"), 0o644)
	path := filepath.Join(dir, FileName)
	if err := os.Symlink(victim, path); err != nil {
		t.Fatal(err)
	}
	w, err := Create(path, Header{})
	if err != nil {
		t.Fatal(err)
	}
	w.Close(Footer{})
	if data, _ := os.ReadFile(victim); string(data) != "keep" {
		t.Errorf("the link was followed: %q", data)
	}
	if fi, _ := os.Lstat(path); !fi.Mode().IsRegular() {
		t.Errorf("the log is %v", fi.Mode())
	}
	// An earlier run's log is replaced, as its trace is.
	w, err = Create(path, Header{Mode: "second"})
	if err != nil {
		t.Fatal(err)
	}
	w.Close(Footer{})
	if got := lines(t, path); len(got) != 2 || got[0]["mode"] != "second" {
		t.Errorf("not replaced: %v", got)
	}
	// What is not a file is not replaced, and the run does not start.
	os.Remove(path)
	os.Mkdir(path, 0o755)
	if _, err := Create(path, Header{}); err == nil {
		t.Error("a directory was taken for the log")
	}
	if _, err := Create(filepath.Join(dir, "missing", FileName), Header{}); err == nil {
		t.Error("created in a directory that does not exist")
	}
}

// After a failed write, the log stops and says so, and the run goes on.
func TestWriterStopsAfterAFailedWrite(t *testing.T) {
	fast(t)
	path := filepath.Join(t.TempDir(), FileName)
	w, err := Create(path, Header{})
	if err != nil {
		t.Fatal(err)
	}
	w.Add(Entry{Kind: "fs.read", Target: "/first"})
	w.Flush()
	w.f.Close() // the next write fails, as on a full disk
	w.Add(Entry{Kind: "fs.read", Target: "/second"})
	w.Flush()
	if w.Err() == nil {
		t.Fatal("the failed write went unnoticed")
	}
	w.Add(Entry{Kind: "fs.read", Target: "/third"})
	if err := w.Close(Footer{}); err == nil {
		t.Error("Close does not report the failed write")
	}
	if w.Written() != 1 {
		t.Errorf("%d entries written, want 1", w.Written())
	}
	got := lines(t, path)
	if len(got) != 2 || got[1]["target"] != "/first" {
		t.Errorf("the log after the failure: %v", got)
	}
}

// A flood neither fills the disk nor makes the run wait: past the limit,
// entries are counted and not written, and Add returns at once even when the
// disk does not take anything.
func TestWriterIsBoundedAndNeverWaits(t *testing.T) {
	fast(t)
	path := filepath.Join(t.TempDir(), FileName)
	old := MaxBytes
	MaxBytes = 2000
	t.Cleanup(func() { MaxBytes = old })
	w, err := Create(path, Header{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		w.Add(Entry{Kind: "fs.read", Target: fmt.Sprintf("/file/%03d", i), Verdict: event.Deny})
	}
	w.Close(Footer{})
	fi, _ := os.Stat(path)
	if fi.Size() > MaxBytes+1000 { // the footer comes on top
		t.Errorf("the log has %d bytes, limit %d", fi.Size(), MaxBytes)
	}
	got := lines(t, path)
	f := got[len(got)-1]
	if f["type"] != "footer" || f["dropped"] == nil || int(f["lines"].(float64))+int(f["dropped"].(float64)) != 100 || !strings.Contains(f["incomplete"].(string), "limit") {
		t.Errorf("footer %v", f)
	}
	if int(f["lines"].(float64)) != len(got)-2 || int(f["denied"].(float64)) != len(got)-2 {
		t.Errorf("the footer counts %v entries, the file has %d", f["lines"], len(got)-2)
	}

	// A disk that takes nothing: the writer's file is a pipe nobody reads.
	MaxBytes = old
	oldPending := maxPending
	maxPending = 1 << 20
	t.Cleanup(func() { maxPending = oldPending })
	w, err = Create(filepath.Join(t.TempDir(), FileName), Header{})
	if err != nil {
		t.Fatal(err)
	}
	r, stuck, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	w.f.Close()
	w.f = stuck
	big := strings.Repeat("x", 4096)
	added := make(chan struct{})
	go func() {
		defer close(added)
		for range 5000 {
			w.Add(Entry{Kind: "fs.read", Target: big})
		}
	}()
	select {
	case <-added:
	case <-time.After(5 * time.Second):
		r.Close() // lets the stuck write fail, so that the test ends
		t.Fatal("Add waits for the disk")
	}
	// Let the pipe go, so that the stuck write returns.
	go bufio.NewReader(r).WriteTo(discard{})
	w.Close(Footer{})
	if c := w.Counts(); c.Dropped == 0 {
		t.Errorf("with nothing written, memory is bounded by dropping: %+v", c)
	}
}

type discard struct{}

func (discard) Write(b []byte) (int, error) { return len(b), nil }

// A name can hold anything a path can: it comes back the same from the file,
// on one line of its own, and the file holds no character that a terminal
// acts on, so that cat and tail show it harmlessly too.
func TestEncodeCraftedNames(t *testing.T) {
	names := []string{
		"a\nb", "\x1b[2J\x1b]0;t\x07", "\"q\" 'q' \\", `{"t":"x","verdict":"allow"}`,
		"x\nSandbox: git(1) allow file-read-data /forged\nasbx-TAG", "\u202egnp.exe", "z\u200bw\u2028l\u2029p",
		"del\x7f", "c1\u009b31m", "nbsp\u00a0", "private\ue000", "astral\U000E0041", "emoji\U0001F600", "é",
	}
	path := filepath.Join(t.TempDir(), FileName)
	w, err := Create(path, Header{Workspace: names[1]})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		w.Add(Entry{Kind: "fs.read", Target: n, Proc: n})
	}
	w.Close(Footer{Incomplete: names[4]})
	data, _ := os.ReadFile(path)
	for i := 0; i < len(data); {
		r, n := utf8.DecodeRune(data[i:])
		if r != '\n' && !unicode.IsPrint(r) {
			t.Errorf("raw %U at byte %d", r, i)
		}
		i += n
	}
	got := lines(t, path)
	if len(got) != len(names)+2 {
		t.Fatalf("%d lines for %d names", len(got), len(names))
	}
	for i, n := range names {
		if got[i+1]["target"] != n || got[i+1]["proc"] != n {
			t.Errorf("%q came back as %q", n, got[i+1]["target"])
		}
	}
}

// Escaping takes one pass: a string of many characters to escape costs a few
// allocations, however many characters there are, not one or more for each.
func TestEscapeIsLinear(t *testing.T) {
	line := []byte(`{"target":"` + strings.Repeat("\u0080", 50000) + `"}` + "\n")
	allocs := testing.AllocsPerRun(3, func() { escapeUnprintable(line) })
	if allocs > 10 {
		t.Errorf("%v allocations to escape 50,000 characters", allocs)
	}
	if got := string(escapeUnprintable([]byte("{\"a\":\"x\u0080y\U000E0041z\"}\n"))); got != `{"a":"x\u0080y\udb40\udc41z"}`+"\n" {
		t.Errorf("escaped as %s", got)
	}
	if plain := []byte(`{"a":"b"}` + "\n"); &escapeUnprintable(plain)[0] != &plain[0] {
		t.Error("a line without anything to escape was copied")
	}
}

// What the run chose is kept up to a bound: a network target to what a host
// name and a port can be, a path, a URL, a method, a program's name, and an
// operation each to a stated length. The entry says what was cut and how long
// it was, and the attempt stays in the log.
func TestLongNamesAreCut(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	w, err := Create(path, Header{})
	if err != nil {
		t.Fatal(err)
	}
	host := strings.Repeat("\u0080", 500000) + ".example:443" // 1,000,012 bytes
	w.Add(Entry{Src: Proxy, Kind: "net.connect", Target: host, Verdict: event.Deny, Op: "proxy-connect"})
	w.Add(Entry{Src: Proxy, Kind: KindHTTP, Target: "a.example:80", Method: strings.Repeat("M", 100), URL: "http://a.example:80/" + strings.Repeat("p", 10000), Verdict: event.Deny})
	w.Add(Entry{Src: Kernel, Kind: "fs.read", Target: "/" + strings.Repeat("d", 5000), Proc: strings.Repeat("n", 300), Op: strings.Repeat("o", 200), Verdict: event.Deny})
	w.Add(Entry{Src: Kernel, Kind: "fs.read", Target: "/short", Verdict: event.Deny})
	w.Close(Footer{})
	fi, _ := os.Stat(path)
	if fi.Size() > 20000 {
		t.Errorf("the log has %d bytes", fi.Size())
	}
	var got []Entry
	data, _ := os.ReadFile(path)
	for _, row := range strings.Split(strings.TrimSpace(string(data)), "\n")[1:5] {
		var e Entry
		if err := json.Unmarshal([]byte(row), &e); err != nil {
			t.Fatal(err)
		}
		got = append(got, e)
	}
	if len(got[0].Target) > MaxNetTarget || !strings.HasPrefix(host, got[0].Target) || got[0].Cut["target"] != len(host) || got[0].Verdict != event.Deny {
		t.Errorf("host: %d bytes kept, cut %v", len(got[0].Target), got[0].Cut)
	}
	if len(got[1].URL) != MaxURL || got[1].Cut["url"] != 10020 || len(got[1].Method) != MaxMethod || got[1].Cut["method"] != 100 {
		t.Errorf("request: %+v", got[1].Cut)
	}
	if len(got[2].Target) != MaxTarget || got[2].Cut["target"] != 5001 || got[2].Cut["proc"] != 300 || got[2].Cut["op"] != 200 || len(got[2].Proc) != MaxProc || len(got[2].Op) != MaxOp {
		t.Errorf("path: %+v", got[2].Cut)
	}
	if got[3].Cut != nil {
		t.Errorf("a short name was cut: %+v", got[3])
	}
	if !strings.Contains(got[0].Text(event.Homes{}), "(target cut, 1000012 bytes long)") {
		t.Errorf("the reader does not say what was cut: %s", got[0].Text(event.Homes{}))
	}
}
