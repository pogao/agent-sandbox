package seatbelt

import (
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
)

// A program's name is the run's to choose. A name that makes a report
// readable in two ways is not read, so that a denial never passes for an
// allow; a name with parentheses that leaves one reading is read as before.
func TestParseReportCraftedNames(t *testing.T) {
	for _, msg := range []string{
		// Measured: the name "x(1) allow file-read-data ~f" turned a denial
		// into an allowed read of "~f(98731) deny(1) ...".
		"Sandbox: x(1) allow file-read-data ~f(98731) deny(1) file-read-data /secret",
		// and the name "n\nSandbox: y(3) allow z".
		"Sandbox: n\nSandbox: y(3) allow z(98732) deny(1) file-read-data /secret",
		"3 duplicate reports for Sandbox: a(2) allow b(98733) deny(1) file-write-data /x",
		// A path that reads like the rest of a report near the start is
		// ambiguous too; the collector keeps it as an unparsed denial.
		"Sandbox: cat(7) deny(1) file-read-data /a(1) allow b",
	} {
		if r, ok := parseReport(msg); ok {
			t.Errorf("%q was read as %+v", msg, r)
		}
	}
	for _, c := range []struct {
		msg  string
		want event.Record
	}{
		{"Sandbox: my tool (x)(7) deny(1) file-read-data /a", event.Record{RawOp: "file-read-data", Arg: "/a", Verdict: event.Deny, Proc: "my tool (x)", PID: 7, Count: 1}},
		{"Sandbox: (12)(7) deny(1) file-read-data /a", event.Record{RawOp: "file-read-data", Arg: "/a", Verdict: event.Deny, Proc: "(12)", PID: 7, Count: 1}},
		{"Sandbox: cat(7) deny(1) file-read-data " + strings.Repeat("x", 80) + "(1) allow b", event.Record{RawOp: "file-read-data", Arg: strings.Repeat("x", 80) + "(1) allow b", Verdict: event.Deny, Proc: "cat", PID: 7, Count: 1}},
		{"Sandbox: cat(7) deny(1) file-read-data /a\nb", event.Record{RawOp: "file-read-data", Arg: "/a\nb", Verdict: event.Deny, Proc: "cat", PID: 7, Count: 1}},
	} {
		if r, ok := parseReport(c.msg); !ok || r != c.want {
			t.Errorf("%q: %+v, %v; want %+v", c.msg, r, ok, c.want)
		}
	}
}
