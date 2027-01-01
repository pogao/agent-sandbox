package event

import (
	"bytes"
	"reflect"
	"testing"
	"time"
)

func TestTraceRoundTrip(t *testing.T) {
	want := &Trace{
		Header: Header{
			Schema: SchemaVersion, Mode: "observe", Backend: "seatbelt", OS: "macOS 27.2.1",
			Executable: "/usr/bin/true", Agent: "fake", Driver: "reference",
			Labels: map[string]string{"task": "t1"},
			Home:   "/h", RealHome: "/h", Workspace: "/w", Tmp: "/t",
			EnvNames: []string{"PATH"}, PlumbingPorts: []int{50001}, BusyPorts: []int{1234},
			Start: time.Unix(1, 0).UTC(), End: time.Unix(2, 0).UTC(), ExitCode: 3,
		},
		Records: []Record{
			{RawOp: "file-read-data", Arg: `/w/a "quoted" <b> é`, Verdict: Allow, Proc: "cat", PID: 7, Count: 2},
			{RawOp: "mach-lookup", Arg: "com.apple.logd", Verdict: Deny, Proc: "cat", PID: 7, Count: 1},
		},
	}
	var buf bytes.Buffer
	if err := want.Write(&buf); err != nil {
		t.Fatal(err)
	}
	got, err := Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip changed the trace:\n got %+v\nwant %+v", got, want)
	}
}

func TestReadRejectsOtherSchema(t *testing.T) {
	if _, err := Read(bytes.NewBufferString(`{"schema":99}`)); err == nil {
		t.Fatal("schema 99 was accepted")
	}
}

func TestDerivedEvents(t *testing.T) {
	head := Header{PlumbingPorts: []int{50001}, BusyPorts: []int{1234}}
	listen := Record{RawOp: "network-inbound", Arg: "local:*:51250", Verdict: Allow, Count: 1}
	tests := []struct {
		rec    Record
		kind   Kind
		target string
		busy   bool
	}{
		{Record{RawOp: "file-read-data", Arg: "/a b/c"}, FSRead, "/a b/c", false},
		{Record{RawOp: "file-write-unlink", Arg: "/a"}, FSWrite, "/a", false},
		{Record{RawOp: "file-write-xattr", Arg: "path:/a b/c xattr:com.apple.provenance"}, FSWrite, "/a b/c", false},
		{Record{RawOp: "file-read-metadata", Arg: "/"}, FSMeta, "/", false},
		{Record{RawOp: "process-exec*", Arg: "/bin/ls"}, ProcExec, "/bin/ls", false},
		{Record{RawOp: "network-outbound", Arg: "remote:*:50001", Verdict: Allow}, Plumbing, "localhost:50001", false},
		{Record{RawOp: "network-outbound", Arg: "remote:*:1234", Verdict: Deny}, NetConnect, "localhost:1234", true},
		{Record{RawOp: "network-outbound", Arg: "remote:*:51250", Verdict: Deny}, NetConnect, "localhost:51250", false},
		{Record{RawOp: "network-outbound", Arg: "remote:*:8080", Verdict: Allow}, NetConnect, "localhost:8080", false},
		{Record{RawOp: "network-outbound", Arg: "remote:*:443", Verdict: Deny}, NetConnect, "direct:443", false},
		{Record{RawOp: "network-outbound", Arg: "/private/var/run/docker.sock", Verdict: Deny}, NetConnect, "unix:/private/var/run/docker.sock", false},
		{Record{RawOp: "network-bind", Arg: "local:*:0"}, NetListen, "localhost:0", false},
		{Record{RawOp: OpProxyConnect, Arg: "Example.COM:443"}, NetConnect, "example.com:443", false},
		{Record{RawOp: "mach-lookup", Arg: "com.apple.logd"}, Platform, "mach-lookup com.apple.logd", false},
		{Record{RawOp: "process-fork"}, Platform, "process-fork", false},
	}
	for _, tt := range tests {
		tr := &Trace{Header: head, Records: []Record{listen, tt.rec}}
		evs := tr.Events()
		e := evs[len(evs)-1]
		if e.Kind != tt.kind || e.Target != tt.target || e.Busy != tt.busy {
			t.Errorf("%s %s = %s %q busy=%v, want %s %q busy=%v",
				tt.rec.RawOp, tt.rec.Arg, e.Kind, e.Target, e.Busy, tt.kind, tt.target, tt.busy)
		}
	}
}

func TestEventsMergeRepeats(t *testing.T) {
	tr := &Trace{Records: []Record{
		{RawOp: "file-write-create", Arg: "/w/a", Verdict: Allow, Proc: "sh", Count: 1},
		{RawOp: "file-write-data", Arg: "/w/a", Verdict: Allow, Proc: "cat", Count: 4},
		{RawOp: "file-write-data", Arg: "/w/a", Verdict: Deny, Proc: "cat", Count: 1},
	}}
	evs := tr.Events()
	if len(evs) != 2 || evs[0].Count != 5 || evs[1].Verdict != Deny {
		t.Fatalf("got %+v, want one allowed event with count 5 and one denied", evs)
	}
}
