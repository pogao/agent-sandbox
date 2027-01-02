package accesslog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pogao/agent-sandbox/internal/event"
)

// Item is one line of a log, read back.
type Item struct {
	N      int // the line number
	Header *Header
	Entry  *Entry
	Footer *Footer
	// Bad is a line that is none of these, or the cut-off end of the file.
	Bad []byte
	Cut bool
}

// Reader reads a log line by line. It reads on after the end of the file
// when more is written, so that it can follow a run.
type Reader struct {
	r       *bufio.Reader
	n       int
	partial []byte
	header  bool
}

func NewReader(r io.Reader) *Reader { return &Reader{r: bufio.NewReaderSize(r, 64<<10)} }

// ErrNewer is returned for a log of a later schema.
var ErrNewer = errors.New("the log was written by a newer asbx")

// Next returns the next whole line. At the end of what is written so far it
// returns io.EOF and keeps what it has of a line begun; a later call goes on
// from there. Call Rest at the real end to get a line that was cut off.
func (r *Reader) Next() (Item, error) {
	line, err := r.r.ReadBytes('\n')
	r.partial = append(r.partial, line...)
	if err != nil {
		return Item{}, err
	}
	line, r.partial = r.partial, nil
	r.n++
	it := Item{N: r.n}
	line = bytes.TrimSuffix(line, []byte("\n"))
	var kind struct {
		Type   string `json:"type"`
		Schema int    `json:"schema"`
	}
	if json.Unmarshal(line, &kind) != nil {
		it.Bad = line
		return it, nil
	}
	switch {
	case kind.Type == "header" && r.n == 1:
		if kind.Schema > Schema {
			return it, fmt.Errorf("%w (schema %d); this one reads schema %d", ErrNewer, kind.Schema, Schema)
		}
		it.Header = new(Header)
		json.Unmarshal(line, it.Header)
		r.header = true
	case kind.Type == "footer":
		it.Footer = new(Footer)
		json.Unmarshal(line, it.Footer)
	case kind.Type == "" && r.header:
		it.Entry = new(Entry)
		if json.Unmarshal(line, it.Entry) != nil {
			it.Entry, it.Bad = nil, line
		}
	default:
		it.Bad = line
	}
	return it, nil
}

// Rest returns the cut-off last line, if there is one.
func (r *Reader) Rest() (Item, bool) {
	if len(r.partial) == 0 {
		return Item{}, false
	}
	r.n++
	it := Item{N: r.n, Bad: r.partial, Cut: true}
	r.partial = nil
	return it, true
}

// Show gives a string that came from the run in a form that does nothing to a
// terminal and cannot pass for more than one field: as it is when it is plain
// printable text without spaces, quotes, or backslashes, and otherwise quoted
// with Go's escapes, which show every control character, invalid byte, and
// invisible format character as an escape.
func Show(s string) string {
	plain := s != ""
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) || r == ' ' || r == '"' || r == '\'' || r == '\\' {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	return strconv.Quote(s)
}

// prose shows asbx's own text, which may hold names from the run: every
// character that is not printable is escaped, spaces stay.
func prose(s string) string {
	q := strconv.Quote(s)
	return strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`)
}

// Homes are the homes of the run, which the reader writes short.
func (h Header) Homes() event.Homes { return event.Homes{Home: h.Home, RealHome: h.RealHome} }

// Text is one entry on one line, with the homes written short: ~ for the
// run's, ${realhome} for the account's when the run had another.
func (e Entry) Text(h event.Homes) string {
	if e.Kind == string(event.Platform) { // an operation and its argument, or a whole report
		e.Target = h.Text(e.Target)
	} else {
		e.Target = h.Path(e.Target)
	}
	e.Rule, e.Origin = h.Text(e.Rule), h.Text(e.Origin)
	var b strings.Builder
	b.WriteString(e.T.Local().Format("15:04:05.000"))
	verdict := "-"
	switch e.Verdict {
	case event.Deny:
		verdict = "DENY"
	case event.Allow:
		verdict = "allow"
	case "":
	default:
		verdict = Show(string(e.Verdict))
	}
	fmt.Fprintf(&b, "  %-5s  %-11s  %s", verdict, Show(e.Kind), Show(e.Target))
	if e.Proc != "" || e.PID != 0 {
		fmt.Fprintf(&b, "  %s[%d]", Show(e.Proc), e.PID)
	}
	if e.Op != "" {
		fmt.Fprintf(&b, "  (%s)", Show(e.Op))
	}
	if e.Count > 1 {
		fmt.Fprintf(&b, "  %d times", e.Count)
	}
	if e.Conn != 0 {
		fmt.Fprintf(&b, "  conn %d", e.Conn)
	}
	if e.Method != "" || e.URL != "" {
		fmt.Fprintf(&b, "  %s %s", Show(e.Method), Show(e.URL))
	}
	if e.QueryBytes > 0 {
		fmt.Fprintf(&b, "  query of %d bytes", e.QueryBytes)
	}
	if e.Status != 0 {
		fmt.Fprintf(&b, "  status %d", e.Status)
	}
	if e.Sent != 0 || e.Received != 0 || e.Kind == KindClose {
		fmt.Fprintf(&b, "  sent %d, received %d", e.Sent, e.Received)
	}
	if e.MS != 0 {
		fmt.Fprintf(&b, "  %d ms", e.MS)
	}
	if e.By != "" {
		fmt.Fprintf(&b, "  by %s", prose(e.By))
		if e.Rule != "" {
			fmt.Fprintf(&b, ": %s", Show(e.Rule))
		}
		if e.Origin != "" {
			fmt.Fprintf(&b, " at %s", Show(e.Origin))
		}
	}
	if e.Watched {
		b.WriteString("  WATCHED: other programs act on this file later")
	}
	if e.Receiver != "" {
		fmt.Fprintf(&b, "  RECEIVER: %s, where anyone with an account can receive what is sent", prose(e.Receiver))
	}
	if e.Handshake != "" {
		fmt.Fprintf(&b, "  handshake: %s", prose(e.Handshake))
		if e.ServerName != "" {
			fmt.Fprintf(&b, ", naming %s", strconv.Quote(e.ServerName))
		}
	}
	if e.Differs {
		b.WriteString("  DIFFERS FROM THE POLICY")
	}
	if len(e.Cut) > 0 {
		names := make([]string, 0, len(e.Cut))
		for name := range e.Cut {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			fmt.Fprintf(&b, "  (%s cut, %d bytes long)", Show(name), e.Cut[name])
		}
	}
	return b.String()
}

// Text tells what run the log is of. The account's home is not written out:
// it is ~ when the run had it as its home, and ${realhome} when not.
func (h Header) Text() string {
	homes := h.Homes()
	home, real := "~", "~"
	if h.Home == "" {
		home = Show(h.Home)
	}
	switch {
	case h.RealHome == "":
		real = Show(h.RealHome)
	case !strings.EqualFold(h.RealHome, h.Home):
		home, real = Show(event.Homes{RealHome: h.RealHome}.Path(h.Home)), "${realhome}"
	}
	return fmt.Sprintf("asbx: log of an %s run at level %s, started %s\nasbx: workspace %s, home %s (the account's: %s), temp %s, policy %s",
		Show(h.Mode), Show(h.Level), h.Start.Local().Format(time.DateTime+" -0700"),
		Show(homes.Path(h.Workspace)), home, real, Show(homes.Path(h.Tmp)), Show(h.PolicyHash))
}

// Text tells how the run ended and what the log may lack, with the homes
// written short.
func (f Footer) Text(h event.Homes) string {
	var b strings.Builder
	fmt.Fprintf(&b, "asbx: ended %s with exit code %d; %d entries, %d of them denied", f.End.Local().Format(time.DateTime+" -0700"), f.ExitCode, f.Lines, f.Denied)
	if f.Differs > 0 {
		fmt.Fprintf(&b, "; %d where the sandbox did not do what the policy says", f.Differs)
	}
	if f.Watched > 0 {
		fmt.Fprintf(&b, "; %d changes of files that other programs act on later (--watched lists them)", f.Watched)
	}
	if f.Heartbeats > 0 || f.HeartbeatsLost > 0 {
		fmt.Fprintf(&b, "\nasbx: heartbeats: %d sent, %d lost", f.Heartbeats, f.HeartbeatsLost)
	}
	if d := f.KernelDelay; d != nil {
		fmt.Fprintf(&b, "; the kernel's reports came after %.1f ms (median), %.1f ms at most", d.Median, d.Max)
	}
	if f.HeartbeatsLost > 0 {
		b.WriteString("\nasbx: the kernel dropped reports during the run, so the log and the trace may lack entries")
	}
	if f.Dropped > 0 {
		fmt.Fprintf(&b, "\nasbx: %d entries were not written, because the log reached its limit", f.Dropped)
	}
	if f.Foreign > 0 {
		fmt.Fprintf(&b, "\nasbx: %d reports of other programs held this run's tag inside a name, or named a path in one of its directories, and were left out", f.Foreign)
	}
	if f.CutReports > 0 {
		b.WriteString("\nasbx: " + CutText(f.CutReports))
	}
	if f.Unparsed > 0 {
		b.WriteString("\nasbx: " + UnparsedText(f.Unparsed))
	}
	if f.ProxyOpen > 0 {
		b.WriteString("\nasbx: " + ProxyOpenText(f.ProxyOpen))
	}
	if f.Incomplete != "" {
		fmt.Fprintf(&b, "\nasbx: incomplete: %s", prose(h.Text(f.Incomplete)))
	}
	return b.String()
}

// UnparsedText tells of reports that could not be read, which a filter on a
// kind other than platform, or on a program, does not show.
func UnparsedText(n int) string {
	if n == 1 {
		return "1 report could not be read and is shown as unparsed (kind platform, op unparsed, no program)"
	}
	return fmt.Sprintf("%d reports could not be read and are shown as unparsed (kind platform, op unparsed, no program)", n)
}

// CutText tells of reports the kernel cut.
func CutText(n int) string {
	if n == 1 {
		return "the kernel cut 1 report of a path in this run's directories, with its tag and the end of its path; it is shown whole as op cut (kind platform, no program), and may be another program's"
	}
	return fmt.Sprintf("the kernel cut %d reports of paths in this run's directories, with their tag and the end of their path; they are shown whole as op cut (kind platform, no program), and may be another program's", n)
}

// ProxyOpenText tells of requests of the proxy that had not ended when the log
// was closed.
func ProxyOpenText(n int) string {
	if n == 1 {
		return "1 request of the proxy had not ended when the log was closed, so its last line and its bytes are missing"
	}
	return fmt.Sprintf("%d requests of the proxy had not ended when the log was closed, so their last lines and their bytes are missing", n)
}

// BadText tells of a line that is not part of a log, without printing it,
// with the homes written short.
func (it Item) BadText(h event.Homes) string {
	s := h.Text(string(it.Bad))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	if it.Cut {
		return fmt.Sprintf("asbx: line %d is cut off, as when asbx was stopped while it wrote: %s", it.N, Show(s))
	}
	return fmt.Sprintf("asbx: line %d is not part of an access log: %s", it.N, Show(s))
}
