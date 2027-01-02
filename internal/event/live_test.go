package event

import "testing"

// One record at a time, a refused connection reads by what is known so far.
func TestEventOfOneRecordAtATime(t *testing.T) {
	tr := &Trace{Header: Header{PlumbingPorts: []int{5000}}}
	listened := map[int]bool{}
	refused := Record{RawOp: "network-outbound", Arg: "remote:*:8080", Verdict: Deny}
	if e := tr.EventOf(refused, listened); e.Target != "direct:8080" {
		t.Errorf("before the listen: %+v", e)
	}
	listen := Record{RawOp: "network-bind", Arg: "local:*:8080", Verdict: Allow}
	Listened(listen, listened)
	Listened(Record{RawOp: "network-bind", Arg: "local:*:9090", Verdict: Deny}, listened)
	if !listened[8080] || listened[9090] {
		t.Errorf("listened %v", listened)
	}
	if e := tr.EventOf(refused, listened); e.Target != "localhost:8080" || e.Kind != NetConnect {
		t.Errorf("after the listen: %+v", e)
	}
	if e := tr.EventOf(Record{RawOp: "network-outbound", Arg: "remote:*:5000", Verdict: Allow}, listened); e.Kind != Plumbing {
		t.Errorf("the run's own port: %+v", e)
	}
	if e := tr.EventOf(Record{RawOp: "file-read-data", Arg: "path:/a/b xattr:x", Verdict: Allow}, listened); e.Kind != FSRead || e.Target != "/a/b" {
		t.Errorf("a file: %+v", e)
	}
}
