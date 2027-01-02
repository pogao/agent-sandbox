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
	c := &collector{tag: "TAG", beats: map[int]bool{}, firstBeat: make(chan struct{}), report: func(at time.Time, r event.Record) { got = append(got, reported{at, r}) }}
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
