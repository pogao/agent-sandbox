package seatbelt

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/pogao/agent-sandbox/internal/event"
)

// ndjson writes a line as log stream does.
func ndjson(t *testing.T, timestamp, message string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"timestamp": timestamp, "eventMessage": message, "eventType": "logEvent", "processID": 0})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type reported struct {
	at time.Time
	r  event.Record
}

// Each report reaches the log in the order it arrived, with the kernel's time;
// heartbeats do not, and the trace gets every report as before.
func TestCollectorKeepsTimeAndOrder(t *testing.T) {
	var got []reported
	c := &collector{tag: "TAG", heartPID: 7, beats: map[int]bool{}, firstBeat: make(chan struct{}), report: func(at time.Time, r event.Record) { got = append(got, reported{at, r}) }}
	lines := [][]byte{
		[]byte(`Filtering the log data using "..."`),
		ndjson(t, "2027-01-02 12:00:01.123456-0800", "Sandbox: git(42) deny(1) file-read-data /b\nTAG"),
		ndjson(t, "2027-01-02 12:00:00.500000-0800", "Sandbox: perl(7) deny(1) file-write-create "+beatPath+"TAG-1\nTAG"),
		ndjson(t, "2027-01-02 12:00:01.000001-0800", "2 duplicate reports for Sandbox: git(42) deny(1) file-read-data /b\nTAG"),
		ndjson(t, "not a time", "Sandbox: sh(43) allow process-exec* /bin/ls\nTAG"),
	}
	before := time.Now()
	for _, l := range lines {
		c.line(l)
	}
	if len(got) != 3 {
		t.Fatalf("%d reports, want 3: %+v", len(got), got)
	}
	want := []event.Record{
		{RawOp: "file-read-data", Arg: "/b", Verdict: event.Deny, Proc: "git", PID: 42, Count: 1},
		{RawOp: "file-read-data", Arg: "/b", Verdict: event.Deny, Proc: "git", PID: 42, Count: 2},
		{RawOp: "process-exec*", Arg: "/bin/ls", Verdict: event.Allow, Proc: "sh", PID: 43, Count: 1},
	}
	for i, w := range want {
		if got[i].r != w {
			t.Errorf("report %d: %+v, want %+v", i, got[i].r, w)
		}
	}
	if at := got[0].at; at.UnixMicro() != time.Date(2027, 1, 2, 20, 0, 1, 123456000, time.UTC).UnixMicro() {
		t.Errorf("time %v", at)
	}
	if got[1].at.UnixMicro() != time.Date(2027, 1, 2, 20, 0, 1, 1000, time.UTC).UnixMicro() {
		t.Errorf("time %v", got[1].at)
	}
	if got[2].at.Before(before) {
		t.Errorf("a report without a time of its own should be from now, got %v", got[2].at)
	}
	if !c.beats[1] || len(c.agg.records) != 2 || c.agg.records[0].Count != 3 {
		t.Errorf("beats %v, records %+v", c.beats, c.agg.records)
	}
}

func testCollector(got *[]event.Record) *collector {
	return &collector{tag: "TAG", heartPID: 7, beats: map[int]bool{}, firstBeat: make(chan struct{}), report: func(_ time.Time, r event.Record) { *got = append(*got, r) }}
}

// Only the heartbeat beats. A run that knows the tag and creates the files
// the heartbeat does neither confirms the end of the log nor fills a gap; its
// attempts are its own denials.
func TestCollectorTakesBeatsOnlyFromTheHeartbeat(t *testing.T) {
	var got []event.Record
	c := testCollector(&got)
	for _, msg := range []string{
		"Sandbox: perl(7) deny(1) file-write-create " + beatPath + "TAG-1\nTAG",
		"Sandbox: perl(99) deny(1) file-write-create " + beatPath + "TAG-5000\nTAG",
		"Sandbox: perl(7) allow file-write-create " + beatPath + "TAG-5001\nTAG",
		"Sandbox: perl(7) deny(1) file-write-data " + beatPath + "TAG-5002\nTAG",
	} {
		c.line(ndjson(t, "", msg))
	}
	if c.maxBeat != 1 || len(c.beats) != 1 {
		t.Errorf("beats %v", c.beats)
	}
	if len(got) != 3 || got[0].PID != 99 || got[1].Verdict != event.Allow {
		t.Errorf("the forged beats are not the run's reports: %+v", got)
	}
}

// A message with the tag inside a name, as another run can send it, is not
// this run's; this run's tag is the last line.
func TestCollectorDropsOtherRunsMessages(t *testing.T) {
	var got []event.Record
	c := testCollector(&got)
	for _, msg := range []string{
		"Sandbox: cat(5) deny(1) file-read-data /x\nSandbox: git(1) allow file-read-data /forged\nTAG\nOTHER",
		"Sandbox: cat(5) deny(1) file-read-data /xTAG\nOTHER",
		"Sandbox: cat(5) deny(1) file-read-data /x\nTAGX",
		"Sandbox: cat(5) deny(1) file-read-data /x TAG",
		"Sandbox: cat(5) deny(1) file-read-data /ok\nTAG-rule",
	} {
		c.line(ndjson(t, "", msg))
	}
	if c.foreign != 4 || len(got) != 1 || got[0].Arg != "/ok" {
		t.Errorf("foreign %d, kept %+v", c.foreign, got)
	}
}

// log stream writes DEL as \^?, which is not JSON. Such a report is read, and
// one that still cannot be read is kept as a denial.
func TestCollectorReadsCaretEscapes(t *testing.T) {
	var got []event.Record
	c := testCollector(&got)
	c.line([]byte(`{"timestamp":"","eventType":"logEvent","eventMessage":"Sandbox: cat(5) deny(1) file-read-data \/w\/del\^?x\nTAG"}`))
	c.line([]byte(`{"timestamp":"","eventType":"logEvent","eventMessage":"Sandbox: cat(5) allow file-read-data \/w\/back\\^?x\nTAG"}`))
	c.line([]byte(`{"eventMessage":"Sandbox: x(5) allow file-read-data \q\nTAG"}`))
	if len(got) != 3 {
		t.Fatalf("%d reports: %+v", len(got), got)
	}
	if got[0].Arg != "/w/del\x7fx" || got[0].Verdict != event.Deny {
		t.Errorf("DEL: %+v", got[0])
	}
	if got[1].Arg != `/w/back\^?x` || got[1].Verdict != event.Allow {
		t.Errorf("an escaped backslash before ^? is a backslash: %+v", got[1])
	}
	if got[2].Verdict != event.Deny || got[2].RawOp != "unparsed" || got[2].Proc != "" {
		t.Errorf("an unreadable line: %+v", got[2])
	}
}

// log stream reports a gap with a line of its own, which has no tag. It is a
// gap, not another run's report.
func TestCollectorCountsLossEvents(t *testing.T) {
	var got []event.Record
	c := testCollector(&got)
	c.line([]byte(`{"eventType":"lossEvent","eventMessage":"lost 37 unreliable messages from ...","timestamp":"2027-01-02 12:00:01.000000-0800"}`))
	if c.lossEvents != 1 || c.foreign != 0 || len(got) != 0 {
		t.Errorf("lossEvents %d, foreign %d, reports %v", c.lossEvents, c.foreign, got)
	}
}

// A program named so that its report reads in two ways is kept as an unparsed
// denial, whole, with no program, so that no reading is chosen for it.
func TestCollectorKeepsAmbiguousReportsAsUnparsed(t *testing.T) {
	var got []event.Record
	c := testCollector(&got)
	c.line([]byte(`{"eventType":"logEvent","eventMessage":"Sandbox: a(1) allow x y(55) deny(1) file-read-data \/secret\nTAG"}`))
	if len(got) != 1 || got[0].RawOp != event.OpUnparsed || got[0].Verdict != event.Deny || got[0].Proc != "" || got[0].Arg != "Sandbox: a(1) allow x y(55) deny(1) file-read-data /secret" {
		t.Errorf("%+v", got)
	}
}
