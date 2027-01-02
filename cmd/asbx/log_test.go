package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/event"
)

// crafted are names a run can give files, programs, and hosts.
var crafted = []string{
	"/w/a\nb",
	"/w/\x1b[2J\x1b]0;title\x07",
	"/w/\"quoted\" 'single' \\back",
	`/w/{"t":"2027-01-01T00:00:00Z","src":"kernel","kind":"fs.read","target":"/forged","verdict":"allow"}`,
	"/w/x\nSandbox: git(1) allow file-read-data /forged\nasbx-TAG",
	"/w/\u202egnp.exe",
	"/w/zero\u200bwidth\u2028line",
	"/w/bad\xff\xfeutf8",
	"/w/del\x7f",
	"/w/\r\rcarriage",
}

// writeLog writes a log with the given entries and returns its path.
func writeLog(t *testing.T, footer bool, entries ...accesslog.Entry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), accesslog.FileName)
	w, err := accesslog.Create(path, accesslog.Header{Mode: "enforce", Level: accesslog.All, Workspace: "/w\x1b[31m", Start: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		w.Add(e)
	}
	if footer {
		w.Close(accesslog.Footer{End: time.Now(), Incomplete: "lost in /w/\x1b[2J\nfake line"})
	} else {
		w.Flush()
	}
	return path
}

func readLogOutput(t *testing.T, path string, filter logFilter, follow, hosts bool) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var buf bytes.Buffer
	out := bufio.NewWriter(&buf)
	if err := printLog(out, f, filter, follow, hosts); err != nil {
		t.Fatal(err)
	}
	out.Flush()
	return buf.String()
}

// noControl fails on any byte of the output that a terminal acts on, other
// than the newline at the end of each line.
func noControl(t *testing.T, out string) {
	t.Helper()
	for i := 0; i < len(out); {
		r, n := utf8.DecodeRuneInString(out[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			t.Errorf("invalid UTF-8 at byte %d: %q", i, out[max(0, i-20):min(len(out), i+20)])
		case r != '\n' && !unicode.IsPrint(r):
			t.Errorf("raw %U at byte %d: %q", r, i, out[max(0, i-20):min(len(out), i+20)])
		}
		i += n
	}
}

// Every crafted name gives one line, in which it shows as an escaped, quoted
// string, and nothing of it reaches the terminal raw.
func TestLogPrintsCraftedNamesHarmlessly(t *testing.T) {
	var entries []accesslog.Entry
	for _, name := range crafted {
		entries = append(entries,
			accesslog.Entry{Src: accesslog.Kernel, Kind: "fs.read", Target: name, Verdict: event.Deny, Proc: name, PID: 7, Op: "file-read-data", By: "no rule"},
			accesslog.Entry{Src: accesslog.Proxy, Kind: accesslog.KindHTTP, Target: name + ":80", Verdict: event.Deny, Method: name, URL: "http://" + name, Conn: 1})
	}
	path := writeLog(t, true, entries...)
	out := readLogOutput(t, path, logFilter{}, false, false)
	noControl(t, out)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	// header (2 lines), entries, footer (2 lines: counts and incomplete)
	if len(lines) != 2+len(entries)+2 {
		t.Fatalf("%d lines for %d entries:\n%s", len(lines), len(entries), out)
	}
	for i, name := range crafted {
		// The log holds valid JSON: an invalid byte becomes U+FFFD.
		var held string
		data, _ := json.Marshal(name)
		json.Unmarshal(data, &held)
		// The proxy's line shows the name in its target; its method is cut
		// to 32 bytes.
		for j, want := range []string{accesslog.Show(held), accesslog.Show(held + ":80")} {
			if line := lines[2+2*i+j]; !strings.Contains(line, want) {
				t.Errorf("line %q does not show %q as %s", line, name, want)
			}
		}
	}
	for _, forged := range []string{"\nSandbox:", "\n19:", "\nasbx-TAG"} {
		if strings.Contains(out, forged) {
			t.Errorf("a name started a line of its own: %q", forged)
		}
	}
	// --hosts prints names of hosts the same way.
	out = readLogOutput(t, path, logFilter{}, false, true)
	noControl(t, out)
	if n := strings.Count(out, "\n"); n != 2+len(crafted)+2 {
		t.Errorf("--hosts: %d lines for %d hosts:\n%s", n, len(crafted), out)
	}
}

// A log cut off by a killed asbx is read up to where it ends, and the reader
// says that it ends early.
func TestLogWithoutFooter(t *testing.T) {
	path := writeLog(t, false, accesslog.Entry{Src: accesslog.Kernel, Kind: "fs.read", Target: "/a", Verdict: event.Deny})
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"t":"2027-01-01T00:00:00Z","src":"kernel","kind":"fs.re` + "\x1b[2J")
	f.Close()
	out := readLogOutput(t, path, logFilter{}, false, false)
	noControl(t, out)
	for _, want := range []string{"DENY   fs.read      /a", "line 3 is cut off", "the log has no footer"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	// A line that is not the log's is named, not printed.
	os.WriteFile(path, []byte("not json \x1b[2J\n"), 0o600)
	if out := readLogOutput(t, path, logFilter{}, false, false); !strings.Contains(out, "line 1 is not part of an access log") {
		t.Errorf("a stray line: %s", out)
	} else {
		noControl(t, out)
	}
	// A newer log is not guessed at.
	os.WriteFile(path, []byte(`{"type":"header","schema":99}`+"\n"), 0o600)
	fh, _ := os.Open(path)
	defer fh.Close()
	var buf bytes.Buffer
	if err := printLog(bufio.NewWriter(&buf), fh, logFilter{}, false, false); err == nil || !strings.Contains(err.Error(), "newer asbx") {
		t.Errorf("schema 99: %v", err)
	}
}

func TestLogFilters(t *testing.T) {
	path := writeLog(t, true,
		accesslog.Entry{Src: accesslog.Kernel, Kind: "fs.read", Target: "/r", Verdict: event.Deny, Proc: "git"},
		accesslog.Entry{Src: accesslog.Kernel, Kind: "fs.write", Target: "/w", Verdict: event.Allow, Proc: "go", Watched: true},
		accesslog.Entry{Src: accesslog.Kernel, Kind: "proc.exec", Target: "/bin/ls", Verdict: event.Allow, Proc: "go"},
		accesslog.Entry{Src: accesslog.Proxy, Kind: "net.connect", Target: "example.com:443", Verdict: event.Allow, Conn: 1},
		accesslog.Entry{Src: accesslog.Proxy, Kind: accesslog.KindClose, Target: "example.com:443", Conn: 1, Sent: 10, Received: 20},
		accesslog.Entry{Src: accesslog.Proxy, Kind: accesslog.KindHTTP, Target: "example.com:80", Verdict: event.Deny, Conn: 2},
		accesslog.Entry{Src: accesslog.Proxy, Kind: accesslog.KindHTTP, Target: "example.com:80", Verdict: event.Allow, Conn: 3, Sent: 1, Received: 2},
	)
	count := func(f logFilter) int {
		return strings.Count(readLogOutput(t, path, f, false, false), "\n") - 4
	}
	for _, c := range []struct {
		f    logFilter
		want int
	}{
		{logFilter{}, 7},
		{logFilter{verdict: "deny"}, 2},
		{logFilter{verdict: "allow"}, 4},
		{logFilter{kinds: []string{"fs"}}, 2},
		{logFilter{kinds: []string{"fs.write", "proc.exec"}}, 2},
		{logFilter{kinds: []string{"net"}}, 4},
		{logFilter{proc: "go"}, 2},
		{logFilter{proc: "go", kinds: []string{"fs"}}, 1},
		{logFilter{watched: true}, 1},
		{logFilter{watched: true, verdict: "deny"}, 0},
	} {
		if got := count(c.f); got != c.want {
			t.Errorf("%+v: %d entries, want %d", c.f, got, c.want)
		}
	}
	out := readLogOutput(t, path, logFilter{}, false, true)
	for _, want := range []string{"example.com:443  allowed 1, denied 0, sent 10 bytes, received 20 bytes", "example.com:80  allowed 1, denied 1, sent 1 bytes, received 2 bytes"} {
		if !strings.Contains(out, want) {
			t.Errorf("--hosts lacks %q:\n%s", want, out)
		}
	}
}

// --follow prints entries as they come and stops at the footer.
func TestLogFollow(t *testing.T) {
	old := followEvery
	followEvery = 5 * time.Millisecond
	t.Cleanup(func() { followEvery = old })
	path := filepath.Join(t.TempDir(), accesslog.FileName)
	w, err := accesslog.Create(path, accesslog.Header{Mode: "enforce"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan string)
	go func() {
		f, _ := os.Open(path)
		defer f.Close()
		var buf bytes.Buffer
		out := bufio.NewWriter(&buf)
		printLog(out, f, logFilter{}, true, false)
		out.Flush()
		done <- buf.String()
	}()
	for i := range 3 {
		w.Add(accesslog.Entry{Src: accesslog.Kernel, Kind: "fs.read", Target: "/f" + string(rune('a'+i)), Verdict: event.Deny})
		w.Flush()
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case out := <-done:
		t.Fatalf("stopped before the footer: %s", out)
	case <-time.After(50 * time.Millisecond):
	}
	w.Close(accesslog.Footer{})
	select {
	case out := <-done:
		if !strings.Contains(out, "/fc") || !strings.Contains(out, "ended") || strings.Contains(out, "no footer") {
			t.Errorf("followed: %s", out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("--follow did not stop at the footer")
	}
}

// A target in the home is shown with ~, as policies write it.
func TestLogShowsTheHomeAsTilde(t *testing.T) {
	path := filepath.Join(t.TempDir(), accesslog.FileName)
	w, err := accesslog.Create(path, accesslog.Header{Home: "/Users/dev"})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/Users/dev/.ssh/id", "/Users/dev", "/Users/developer/x", "/etc/hosts"} {
		w.Add(accesslog.Entry{Kind: "fs.read", Target: target, Verdict: event.Deny})
	}
	w.Close(accesslog.Footer{})
	out := readLogOutput(t, path, logFilter{}, false, false)
	for _, want := range []string{" ~/.ssh/id\n", " ~\n", " /Users/developer/x\n", " /etc/hosts\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
}

// asbx log says how many reports could not be read, and how many the kernel
// cut, whatever the filter, with the footer or without it.
func TestLogSaysWhatCouldNotBeRead(t *testing.T) {
	entries := []accesslog.Entry{
		{Src: accesslog.Kernel, Kind: "platform", Target: "unparsed Sandbox: a(1) allow x y(55) deny(1) file-read-data /secret", Op: event.OpUnparsed, Verdict: event.Deny},
		{Src: accesslog.Kernel, Kind: "platform", Target: "cut Sandbox: perl(55) deny(1) file-read-data /w/ddd<…>", Op: event.OpCut, Verdict: event.Deny},
		{Src: accesslog.Kernel, Kind: "fs.read", Target: "/a", Proc: "cat", Verdict: event.Deny},
	}
	for _, footer := range []bool{true, false} {
		path := writeLog(t, footer, entries...)
		for _, filter := range []logFilter{{kinds: []string{"fs"}}, {proc: "cat"}, {verdict: "allow"}, {}} {
			out := readLogOutput(t, path, filter, false, false)
			if !strings.Contains(out, "1 report could not be read and is shown as unparsed") || !strings.Contains(out, "the kernel cut 1 report of a path") {
				t.Errorf("footer %v, filter %+v:\n%s", footer, filter, out)
			}
		}
	}
}

// --hosts says when a tunnel has no closing line, rather than counting its
// bytes as none, and counts a closing line with its net.connect whatever the
// filter.
func TestLogHostsSaysWhatHasNoClosingLine(t *testing.T) {
	path := writeLog(t, true,
		accesslog.Entry{Src: accesslog.Proxy, Kind: "net.connect", Target: "a.example:443", Verdict: event.Allow, Conn: 1},
		accesslog.Entry{Src: accesslog.Proxy, Kind: "net.connect", Target: "a.example:443", Verdict: event.Allow, Conn: 2},
		accesslog.Entry{Src: accesslog.Proxy, Kind: accesslog.KindClose, Target: "a.example:443", Conn: 1, Sent: 10, Received: 20},
		accesslog.Entry{Src: accesslog.Proxy, Kind: "net.connect", Target: "b.example:443", Verdict: event.Allow, Conn: 3},
		accesslog.Entry{Src: accesslog.Proxy, Kind: "net.connect", Target: "b.example:443", Verdict: event.Allow, Conn: 4},
		accesslog.Entry{Src: accesslog.Proxy, Kind: "net.connect", Target: "c.example:443", Verdict: event.Deny, Conn: 5},
	)
	for _, f := range []logFilter{{}, {verdict: "allow"}, {kinds: []string{"net.connect"}}} {
		out := readLogOutput(t, path, f, false, true)
		for _, want := range []string{
			"a.example:443  allowed 2, denied 0, sent 10 bytes, received 20 bytes; 1 connection has no closing line, so its bytes are not counted\n",
			"b.example:443  allowed 2, denied 0, sent 0 bytes, received 0 bytes; 2 connections have no closing line, so their bytes are not counted\n",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%+v: no %q in\n%s", f, want, out)
			}
		}
		if f.verdict == "" && !strings.Contains(out, "c.example:443  allowed 0, denied 1, sent 0 bytes, received 0 bytes\n") {
			t.Errorf("a refused tunnel is not open:\n%s", out)
		}
	}
	// A filter that leaves out the net.connect leaves out its bytes too.
	if out := readLogOutput(t, path, logFilter{verdict: "deny"}, false, true); strings.Contains(out, "a.example") {
		t.Errorf("--verdict deny:\n%s", out)
	}
}

// Under a throwaway home, a path in the account's home is shown as
// ${realhome}, in every place the reader prints a path or a rule, and the
// account's home itself is never printed. The file keeps the full paths.
func TestLogWritesTheAccountsHomeShort(t *testing.T) {
	const real = "/Users/dev"
	for _, home := range []string{"/private/tmp/asbx-home-1", real + "/.asbx/home"} {
		path := filepath.Join(t.TempDir(), accesslog.FileName)
		w, err := accesslog.Create(path, accesslog.Header{Mode: "enforce", Level: accesslog.Denied, Start: time.Now(),
			Home: home, RealHome: real, Workspace: real + "/repos/p", Tmp: "/private/tmp/asbx-2"})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range []accesslog.Entry{
			{Src: accesslog.Kernel, Kind: "fs.read", Target: real + "/.ssh/id", Verdict: event.Deny, Proc: "cat", By: "rule", Rule: "home.mode throwaway", Origin: real + "/policies/p.yaml:4:9"},
			{Src: accesslog.Kernel, Kind: "fs.write", Target: home + "/.gitconfig", Verdict: event.Deny, Proc: "git", By: "no rule"},
			{Src: accesslog.Kernel, Kind: "fs.write", Target: real + "/repos/p/runs/x/trace.jsonl", Verdict: event.Deny, Proc: "sh", By: "rule", Rule: "run output " + real + "/repos/p/runs/x", Origin: real + "/repos/p/.git"},
			{Src: accesslog.Kernel, Kind: "net.connect", Target: "unix:" + real + "/.docker/run/docker.sock", Verdict: event.Deny, Proc: "docker", By: "sensitive list"},
			{Src: accesslog.Kernel, Kind: "platform", Target: "cut Sandbox: perl(55) deny(1) file-read-data " + real + "/repos/p/ddd<…>", Verdict: event.Deny, Op: event.OpCut},
		} {
			w.Add(e)
		}
		w.Close(accesslog.Footer{End: time.Now(), Incomplete: "asbx stopped early: open " + real + "/repos/p/runs/x/trace.jsonl: disk full"})
		f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		f.WriteString(`{"t":"2027-01-01T00:00:00Z","target":"` + real + `/.aws/credentials"` + "\n")
		f.Close()

		out := readLogOutput(t, path, logFilter{}, false, false) + readLogOutput(t, path, logFilter{}, false, true)
		for _, want := range []string{
			"asbx: workspace ${realhome}/repos/p, home " + strings.Replace(home, real, "${realhome}", 1) + " (the account's: ${realhome}), temp /private/tmp/asbx-2,",
			"DENY   fs.read      ${realhome}/.ssh/id  cat[0]",
			`by rule: "home.mode throwaway" at ${realhome}/policies/p.yaml:4:9`,
			"DENY   fs.write     ~/.gitconfig  git[0]",
			`fs.write     ${realhome}/repos/p/runs/x/trace.jsonl  sh[0]  by rule: "run output ${realhome}/repos/p/runs/x" at ${realhome}/repos/p/.git`,
			"DENY   net.connect  unix:${realhome}/.docker/run/docker.sock  docker[0]",
			`"cut Sandbox: perl(55) deny(1) file-read-data ${realhome}/repos/p/ddd<…>"`,
			"asbx: incomplete: asbx stopped early: open ${realhome}/repos/p/runs/x/trace.jsonl: disk full",
			`\"target\":\"${realhome}/.aws/credentials\"`,
			"\nunix:${realhome}/.docker/run/docker.sock  allowed 0, denied 1,",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("home %s: no %q in\n%s", home, want, out)
			}
		}
		if strings.Contains(out, real+"/") || strings.Contains(out, real+" ") {
			t.Errorf("home %s: the account's home is printed:\n%s", home, out)
		}
		if data, _ := os.ReadFile(path); !strings.Contains(string(data), `"target":"`+real+`/.ssh/id"`) {
			t.Errorf("the file does not keep the full path:\n%s", data)
		}
	}
}

// With the account's home as the run's, the home is ~ and ${realhome} does
// not appear.
func TestLogWritesTheHomeAsTildeWhenItIsTheAccounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), accesslog.FileName)
	w, err := accesslog.Create(path, accesslog.Header{Home: "/Users/dev", RealHome: "/Users/dev", Workspace: "/Users/dev/repos/p", Tmp: "/private/tmp/asbx-2"})
	if err != nil {
		t.Fatal(err)
	}
	w.Add(accesslog.Entry{Kind: "fs.read", Target: "/Users/dev/.ssh/id", Verdict: event.Deny})
	w.Close(accesslog.Footer{})
	out := readLogOutput(t, path, logFilter{}, false, false)
	for _, want := range []string{"asbx: workspace ~/repos/p, home ~ (the account's: ~), temp /private/tmp/asbx-2,", " ~/.ssh/id\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "/Users/dev") || strings.Contains(out, "${realhome}") {
		t.Errorf("the home is not ~ everywhere:\n%s", out)
	}
}

// Homes whose names hold quotes, spaces, escapes, line breaks, and bytes that
// are not UTF-8: paths in them are still written short, the run's home in the
// header is escaped, and nothing reaches the terminal raw.
func TestLogWritesOddHomesShortAndEscaped(t *testing.T) {
	real := "/Users/o'd \"d\"\\ \x1b[2J\nname\xff"
	home := "/private/tmp/asbx-home-\x1b]0;title\x07\u202e"
	path := filepath.Join(t.TempDir(), accesslog.FileName)
	w, err := accesslog.Create(path, accesslog.Header{Home: home, RealHome: real, Workspace: real + "/ws", Tmp: "/t"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range append([]string{real + "/.ssh/id", home + "/.gitconfig", real + "2/x"}, crafted...) {
		w.Add(accesslog.Entry{Src: accesslog.Kernel, Kind: "fs.read", Target: name, Verdict: event.Deny, Proc: "cat", Origin: real + "/p.yaml:1:1", By: "rule", Rule: "filesystem.deny " + real + "/**"})
	}
	w.Close(accesslog.Footer{Incomplete: "lost in " + real + "/ws"})
	out := readLogOutput(t, path, logFilter{}, false, false)
	noControl(t, out)
	// The log holds valid JSON: an invalid byte becomes U+FFFD, in the
	// header as in the entries.
	held := strings.ToValidUTF8(real, "\uFFFD")
	for _, want := range []string{
		"asbx: workspace ${realhome}/ws, home " + accesslog.Show(home) + " (the account's: ${realhome}), temp /t,",
		"  DENY   fs.read      ${realhome}/.ssh/id  cat[0]",
		`by rule: "filesystem.deny ${realhome}/**" at ${realhome}/p.yaml:1:1`,
		"  DENY   fs.read      ~/.gitconfig  cat[0]",
		"  DENY   fs.read      " + accesslog.Show(held+"2/x") + "  cat[0]",
		"asbx: incomplete: lost in ${realhome}/ws",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if lines := strings.Count(out, "\n"); lines != 2+3+len(crafted)+2 {
		t.Errorf("%d lines:\n%s", lines, out)
	}
}
