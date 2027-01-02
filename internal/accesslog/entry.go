// Package accesslog is the access log of a run: one line for every operation
// the kernel reported and every request the proxy handled, in the order asbx
// received them, each with its time and what decided it. It is written outside
// the sandbox, beside the trace, while the run goes. The trace stays what the
// policy tools read; this log is for people and for other tools.
package accesslog

import (
	"time"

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
}
