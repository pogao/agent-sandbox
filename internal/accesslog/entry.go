// Package accesslog is the access log of a run: one line for every operation
// the kernel reported and every request the proxy handled, in the order asbx
// received them, each with its time and what decided it. It is written outside
// the sandbox, beside the trace, while the run goes. The trace stays what the
// policy tools read; this log is for people and for other tools.
package accesslog

import (
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pogao/agent-sandbox/internal/event"
)

// Kinds that only the proxy writes. The others are the trace's own.
const (
	// KindClose ends a tunnel: how long it was open and what went through.
	KindClose = "net.close"
	// KindHTTP is one plain http request, with what decided it and what came
	// of it.
	KindHTTP = "net.http"
)

// Sources of a line.
const (
	Kernel = "kernel"
	Proxy  = "proxy"
)

// Entry is one line of the log. Kind and Target are those of the trace
// (event.Event), so that a kernel line or a net.connect line can be given to
// asbx policy explain as it is.
//
// An entry never holds file contents, program arguments, environment values,
// headers, bodies, or the user information and query of a URL.
type Entry struct {
	T       time.Time     `json:"t"`
	Src     string        `json:"src"`
	Kind    string        `json:"kind"`
	Target  string        `json:"target,omitempty"`
	Verdict event.Verdict `json:"verdict,omitempty"`
	// By, Rule, and Origin are what policy.Decide names for the event.
	// Differs says that Decide disagrees with what happened.
	By      string `json:"by,omitempty"`
	Rule    string `json:"rule,omitempty"`
	Origin  string `json:"origin,omitempty"`
	Differs bool   `json:"differs,omitempty"`
	// Watched marks an allowed write to a path that other programs act on
	// later (filesystem.watch_write), which every level reports.
	Watched bool `json:"watched,omitempty"`
	// Receiver is the kind of a host where anyone with an account can
	// receive what is sent, for a connection of observe mode.
	Receiver string `json:"receiver,omitempty"`
	// Handshake says why the proxy refused a tunnel's TLS handshake, and
	// ServerName is the host that the handshake named, if any.
	Handshake  string `json:"handshake,omitempty"`
	ServerName string `json:"server_name,omitempty"`

	Proc string `json:"proc,omitempty"`
	PID  int    `json:"pid,omitempty"`
	// Op is the raw operation, as the kernel or the proxy names it.
	Op string `json:"op,omitempty"`
	// Count is how many operations the kernel merged into one report, when
	// more than one.
	Count int `json:"count,omitempty"`

	// Conn numbers the requests the proxy received, so that a net.close
	// belongs to its net.connect.
	Conn   int64  `json:"conn,omitempty"`
	Method string `json:"method,omitempty"`
	// URL is a plain http request's URL without its user information, query,
	// and fragment. QueryBytes is how long the query was.
	URL        string `json:"url,omitempty"`
	QueryBytes int    `json:"query_bytes,omitempty"`
	Status     int    `json:"status,omitempty"`
	// Sent and Received count the bytes between the proxy and the host, in
	// both directions, headers included.
	Sent     int64 `json:"sent,omitempty"`
	Received int64 `json:"received,omitempty"`
	MS       int64 `json:"ms,omitempty"`

	// Cut names each field that was longer than an entry keeps, with its
	// length in bytes; the field holds its beginning.
	Cut map[string]int `json:"cut,omitempty"`
}

// What an entry keeps of a string the run chose, in bytes. A host name has at
// most 253 bytes, so a network target, a host and its port, at most 259; a
// path handed to the kernel at most 1,024, and the text of a report the
// kernel cuts at about 1,000.
const (
	MaxNetTarget = 259
	MaxTarget    = 4096
	MaxURL       = 2048
	MaxMethod    = 32
	MaxProc      = 256
	MaxOp        = 128
	// A server name, as sent, is at most 65,535 bytes; a host name at most 253.
	MaxServerName = 255
)

// bound cuts what is longer than an entry keeps, and says so in Cut.
func (e *Entry) bound() {
	target := MaxTarget
	if strings.HasPrefix(e.Kind, "net.") {
		target = MaxNetTarget
	}
	for _, f := range []struct {
		name string
		s    *string
		max  int
	}{{"target", &e.Target, target}, {"url", &e.URL, MaxURL}, {"method", &e.Method, MaxMethod}, {"proc", &e.Proc, MaxProc}, {"op", &e.Op, MaxOp}, {"server_name", &e.ServerName, MaxServerName}} {
		if len(*f.s) <= f.max {
			continue
		}
		if e.Cut == nil {
			e.Cut = map[string]int{}
		}
		e.Cut[f.name] = len(*f.s)
		end := f.max
		for end > 0 && !utf8.RuneStart((*f.s)[end]) {
			end--
		}
		*f.s = (*f.s)[:end]
	}
}
