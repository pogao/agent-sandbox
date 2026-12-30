package event

import (
	"strings"
	"testing"
)

// Adversarial review of U0. Each test fails today and states what should hold.

func last(t *Trace) Event {
	evs := t.Events()
	return evs[len(evs)-1]
}

// Every profile allows the run's own proxy port on loopback, and the kernel
// reports only the port. So a denied connection to that port number went to
// another machine, and is not plumbing.
func TestReviewDeniedConnectionToProxyPortNumberIsNotPlumbing(t *testing.T) {
	e := last(&Trace{Header: Header{PlumbingPorts: []int{50001}}, Records: []Record{
		{RawOp: "network-outbound", Arg: "remote:*:50001", Verdict: Deny, Count: 1},
	}})
	if e.Kind != NetConnect || e.Target != "direct:50001" {
		t.Errorf("a denied direct connection became %s %s, want net.connect direct:50001", e.Kind, e.Target)
	}
}

// The proxy listens on its port; the agent has no business doing so.
func TestReviewListeningOnProxyPortIsNotPlumbing(t *testing.T) {
	e := last(&Trace{Header: Header{PlumbingPorts: []int{50001}}, Records: []Record{
		{RawOp: "network-bind", Arg: "local:*:50001", Verdict: Allow, Count: 1},
	}})
	if e.Kind != NetListen {
		t.Errorf("the agent binding the proxy's port became %s, want net.listen", e.Kind)
	}
}

// A process whose bind was denied is not listening, so a denied connection to
// the same port number is not evidence of loopback traffic.
func TestReviewDeniedBindDoesNotMakeAConnectionLoopback(t *testing.T) {
	e := last(&Trace{Records: []Record{
		{RawOp: "network-bind", Arg: "local:*:8443", Verdict: Deny, Count: 1},
		{RawOp: "network-outbound", Arg: "remote:*:8443", Verdict: Deny, Count: 1},
	}})
	if e.Target != "direct:8443" {
		t.Errorf("target = %s, want direct:8443", e.Target)
	}
}

// "localhost:*" never covers a port that was in use before the run. Going
// through the proxy must not change that.
func TestReviewBusyPortThroughProxyIsBusy(t *testing.T) {
	for _, arg := range []string{"localhost:1234", "127.0.0.1:1234", "[::1]:1234"} {
		e := last(&Trace{Header: Header{BusyPorts: []int{1234}}, Records: []Record{
			{RawOp: OpProxyConnect, Arg: arg, Verdict: Allow, Count: 1},
		}})
		if !e.Busy {
			t.Errorf("%s %s: Busy is false for a port in BusyPorts", OpProxyConnect, arg)
		}
	}
}

// §5.1 rule 6 leaves stat and path traversal uncontrolled. The value of an
// extended attribute, such as a resource fork, is data stored in the file.
func TestReviewReadingAnAttributeValueIsARead(t *testing.T) {
	if k := KindOf("file-read-xattr"); k == FSMeta {
		t.Errorf("file-read-xattr is %s, which every policy allows on every path", k)
	}
}

// A line that is not a record must be an error, or its event is lost: it turns
// into a platform event with no name, which "policy check" does not judge.
func TestReviewReadRejectsLinesThatAreNotRecords(t *testing.T) {
	const head = `{"schema":1,"mode":"enforce","home":"/h"}` + "\n"
	for name, text := range map[string]string{
		"other field names": head + `{"op":"file-write-unlink","path":"/h/x","verdict":"deny","count":1}` + "\n",
		"unknown verdict":   head + `{"raw_op":"file-write-unlink","arg":"/h/x","verdict":"denied","count":1}` + "\n",
		"two traces joined": head + head + `{"raw_op":"file-read-data","arg":"/h/x","verdict":"allow","count":1}` + "\n",
	} {
		if tr, err := Read(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted, first record is %+v", name, tr.Records[0])
		}
	}
}
