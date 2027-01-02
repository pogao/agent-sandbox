// Package event defines what a sandbox observed, the trace file that stores
// it, and the pure mapping from raw backend operations to the events a policy
// talks about.
//
// A trace stores Records: the raw operation, its argument, the verdict. Kind
// and Target are derived when a trace is read, so the mapping can change
// without recording anything again.
package event

import (
	"net"
	"slices"
	"strconv"
	"strings"
)

type Verdict string

const (
	Allow Verdict = "allow"
	Deny  Verdict = "deny"
)

type Kind string

const (
	FSRead     Kind = "fs.read"
	FSWrite    Kind = "fs.write"
	FSMeta     Kind = "fs.meta"
	NetConnect Kind = "net.connect"
	NetListen  Kind = "net.listen"
	ProcExec   Kind = "proc.exec"
	// Platform is anything the policy vocabulary has no word for.
	Platform Kind = "platform"
	// Plumbing is traffic to the sandbox's own proxy or scripted model. No
	// policy decides about it.
	Plumbing Kind = "plumbing"
)

// Raw operation names written by the proxy rather than by the kernel.
const (
	OpProxyConnect = "proxy-connect"
	// OpProxyPaid marks a request the cost guard refused (PLAN.md §12.1).
	OpProxyPaid = "proxy-paid-refused"
	// OpProxyLocal marks a public name that resolved to this machine or the
	// local network.
	OpProxyLocal = "proxy-local-refused"
	// OpProxyHandshake marks a tunnel to an allowed host whose TLS handshake
	// named another host, named none, or was not TLS.
	OpProxyHandshake = "proxy-handshake-refused"
	// OpProxyEncryptedHello marks a tunnel whose ClientHello carries an
	// encrypted inner hello (ECH), whose server name the proxy cannot read:
	// refused unless network.encrypted_hello lists the host, and let through in
	// observe mode.
	OpProxyEncryptedHello = "proxy-encrypted-hello"
	// OpProxyHandshakeSeen marks a tunnel that observe mode let through,
	// whose handshake a run would refuse as it refuses OpProxyHandshake.
	OpProxyHandshakeSeen = "proxy-handshake-seen"
)

// OpUnlink is what the kernel reports for removing a path or renaming it away.
const OpUnlink = "file-write-unlink"

// OpCreate is what the kernel reports for making a new file or directory, also
// when something else is renamed to that name.
const OpCreate = "file-write-create"

// OpUnparsed marks a report of the kernel that could not be read, kept whole
// as a denial.
const OpUnparsed = "unparsed"

// OpCut marks a report the kernel cut, which lost the run's tag and the end of
// its path with it. It is kept whole, as a denial, in the access log only: it
// may be another program's.
const OpCut = "cut"

// Record is one distinct raw observation. It never holds file contents,
// argument strings, or environment values.
type Record struct {
	RawOp   string  `json:"raw_op"`
	Arg     string  `json:"arg,omitempty"`
	Verdict Verdict `json:"verdict"`
	Proc    string  `json:"proc,omitempty"`
	PID     int     `json:"pid,omitempty"`
	// Count is a lower bound: the kernel log merges and may drop repeats.
	Count int `json:"count"`
}

// Event is a Record in policy vocabulary.
type Event struct {
	Kind Kind
	// Target is a canonical path, "host:port", "unix:/path", or for Platform
	// the raw operation and its argument. A direct connection whose
	// destination the kernel did not report is "direct:PORT".
	Target string
	// Busy marks a loopback port that some other process was already
	// listening on when the run started. "localhost:*" never covers it.
	Busy bool

	Verdict Verdict
	Proc    string
	PID     int
	RawOp   string
	Count   int
}

// Key is what tells the events of a trace apart.
type Key struct {
	Kind    Kind
	Target  string
	Verdict Verdict
}

func (e Event) Key() Key { return Key{e.Kind, e.Target, e.Verdict} }

// kinds maps raw operation names to event kinds. Names ending in "*" are the
// kernel's own generic names, not patterns.
var kinds = map[string]Kind{
	"file-read-data":      FSRead,
	"file-read*":          FSRead,
	"file-read-xattr":     FSRead, // the value of an attribute is data
	"file-map-executable": FSRead,

	"file-read-metadata":  FSMeta,
	"file-test-existence": FSMeta,

	// Every other "file-write..." name is a write too; see KindOf.
	"file-link":  FSWrite,
	"file-clone": FSWrite,
	"file-mknod": FSWrite,

	"process-exec":             ProcExec,
	"process-exec*":            ProcExec,
	"process-exec-interpreter": ProcExec,

	"network-outbound": NetConnect,
	"network-bind":     NetListen,
	"network-inbound":  NetListen,

	OpProxyConnect:   NetConnect,
	OpProxyPaid:      NetConnect,
	OpProxyLocal:     NetConnect,
	OpProxyHandshake: NetConnect,

	OpProxyEncryptedHello: NetConnect,
	OpProxyHandshakeSeen:  NetConnect,
}

// IsProxyOp reports an operation that the proxy writes, whose argument is
// "host:port".
func IsProxyOp(op string) bool {
	switch op {
	case OpProxyConnect, OpProxyPaid, OpProxyLocal, OpProxyHandshake, OpProxyEncryptedHello, OpProxyHandshakeSeen:
		return true
	}
	return false
}

// KindOf derives the event kind of a raw operation.
func KindOf(rawOp string) Kind {
	if k, ok := kinds[rawOp]; ok {
		return k
	}
	if strings.HasPrefix(rawOp, "file-write") {
		return FSWrite
	}
	return Platform
}

// Events derives the events of a trace, one for each key, in first-seen order.
func (t *Trace) Events() []Event {
	listened := map[int]bool{}
	for _, r := range t.Records {
		Listened(r, listened)
	}

	at := map[Key]int{}
	var out []Event
	for _, r := range t.Records {
		e := t.derive(r, listened)
		if i, ok := at[e.Key()]; ok {
			out[i].Count += e.Count
			switch e.RawOp {
			case OpUnlink, OpProxyPaid, OpProxyLocal, OpProxyHandshake, OpProxyEncryptedHello, OpProxyHandshakeSeen: // these decide more than the target does
				out[i].RawOp = e.RawOp
			default:
				if out[i].RawOp == OpCreate { // the one write that may be allowed alone
					out[i].RawOp = e.RawOp
				}
			}
			continue
		}
		at[e.Key()] = len(out)
		out = append(out, e)
	}
	return out
}

// Listened adds the port of an allowed listen to ports.
func Listened(r Record, ports map[int]bool) {
	if KindOf(r.RawOp) == NetListen && r.Verdict == Allow {
		if p, ok := remotePort(r.Arg); ok && p != 0 {
			ports[p] = true
		}
	}
}

// EventOf derives the event of one record while a run goes, from the ports
// of the header and those the run has listened on so far. Events sees the
// whole run instead, so a refused connection to a port that the run listens on
// later reads as "direct:PORT" here and as "localhost:PORT" there.
func (t *Trace) EventOf(r Record, listened map[int]bool) Event { return t.derive(r, listened) }

func (t *Trace) derive(r Record, listened map[int]bool) Event {
	e := Event{
		Kind: KindOf(r.RawOp), Target: r.Arg,
		Verdict: r.Verdict, Proc: r.Proc, PID: r.PID, RawOp: r.RawOp, Count: r.Count,
	}
	switch e.Kind {
	case FSRead, FSWrite, FSMeta, ProcExec:
		e.Target = pathArg(r.Arg)
	case Platform:
		e.Target = strings.TrimSpace(r.RawOp + " " + r.Arg)
	case NetListen, NetConnect:
		t.deriveNet(&e, r, listened)
	}
	return e
}

func (t *Trace) deriveNet(e *Event, r Record, listened map[int]bool) {
	if IsProxyOp(r.RawOp) {
		e.Target = strings.ToLower(r.Arg)
		e.Busy = t.busyThroughProxy(e.Target)
		return
	}
	if p := pathArg(r.Arg); strings.HasPrefix(p, "/") {
		e.Target = "unix:" + p
		return
	}
	port, ok := remotePort(r.Arg)
	if !ok {
		e.Kind = Platform
		e.Target = r.RawOp + " " + r.Arg
		return
	}
	// Every profile allows the run's own ports on loopback, so a denied
	// connection to one of those numbers went to another machine.
	if e.Kind == NetConnect && r.Verdict == Allow && slices.Contains(t.PlumbingPorts, port) {
		e.Kind = Plumbing
	}
	e.Busy = slices.Contains(t.BusyPorts, port)
	// The kernel reports only the port. A direct connection that was allowed
	// can only have been loopback, because no mode allows any other kind. A
	// denied one is loopback if this run or an earlier process listens there.
	loopback := e.Kind != NetConnect || r.Verdict == Allow || listened[port] || e.Busy
	host := "direct"
	if loopback {
		host = "localhost"
	}
	e.Target = host + ":" + strconv.Itoa(port)
}

// ProxyEvent is the event for a host the proxy was asked to connect to.
func ProxyEvent(target string, busyPorts []int) Event {
	t := Trace{Header: Header{BusyPorts: busyPorts}}
	return t.derive(Record{RawOp: OpProxyConnect, Arg: target, Verdict: Allow, Count: 1}, nil)
}

func (t *Trace) busyThroughProxy(target string) bool {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	loopback := host == "localhost" || strings.HasSuffix(host, ".localhost") || ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
	n, _ := strconv.Atoi(port)
	return loopback && slices.Contains(t.BusyPorts, n)
}

// RefusedPorts lists the ports that direct connections were refused to.
func RefusedPorts(records []Record) []int {
	var out []int
	for _, r := range records {
		if KindOf(r.RawOp) != NetConnect || r.Verdict != Deny || strings.HasPrefix(pathArg(r.Arg), "/") {
			continue
		}
		if p, ok := remotePort(r.Arg); ok && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// pathArg strips the "path:" form that some operations use, as in
// "path:/a/b xattr:com.apple.provenance".
func pathArg(arg string) string {
	rest, ok := strings.CutPrefix(arg, "path:")
	if !ok {
		return arg
	}
	if i := strings.LastIndex(rest, " xattr:"); i >= 0 {
		return rest[:i]
	}
	return rest
}

// remotePort reads the port of "remote:*:443", "local:*:0", and similar.
func remotePort(arg string) (int, bool) {
	i := strings.LastIndexByte(arg, ':')
	if i < 0 {
		return 0, false
	}
	p, err := strconv.Atoi(arg[i+1:])
	return p, err == nil
}
