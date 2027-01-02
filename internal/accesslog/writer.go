package accesslog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/pogao/agent-sandbox/internal/event"
)

// Schema changes only when an old reader would misread a new log.
const Schema = 1

// FileName is the name of the log in a run's output directory.
const FileName = "access.jsonl"

// Levels say which allowed operations the kernel reports. Refusals and the
// proxy's lines are logged at every level.
const (
	Denied  = "denied"
	Actions = "actions"
	All     = "all"
)

// Header is the first line of a log.
type Header struct {
	Type       string    `json:"type"` // "header"
	Schema     int       `json:"schema"`
	Mode       string    `json:"mode"`
	Level      string    `json:"level"`
	Start      time.Time `json:"start"`
	Home       string    `json:"home"`
	RealHome   string    `json:"real_home"`
	Workspace  string    `json:"workspace"`
	Tmp        string    `json:"tmp"`
	PolicyHash string    `json:"policy_hash,omitempty"`
	// AllowPaidModels says that asbx run was given --allow-paid-models: the
	// refusal of paid model hosts was lifted, and env.credentials passed.
	AllowPaidModels bool `json:"allow_paid_models,omitempty"`
}

// Footer is the last line. A log without one belongs to a run that is still
// going, or to an asbx that was killed or could not write.
type Footer struct {
	Type     string    `json:"type"` // "footer"
	End      time.Time `json:"end"`
	ExitCode int       `json:"exit_code"`
	// Lines counts the entries, header and footer left out. Denied and
	// Differs count those entries.
	Lines   int `json:"lines"`
	Denied  int `json:"denied"`
	Differs int `json:"differs,omitempty"`
	// Dropped entries were not written, because the log reached its limit.
	Dropped        int `json:"dropped,omitempty"`
	Heartbeats     int `json:"heartbeats,omitempty"`
	HeartbeatsLost int `json:"heartbeats_lost,omitempty"`
	// Foreign counts reports of other programs that held this run's tag in
	// a name, or named a path in one of its directories; they are left out.
	Foreign int `json:"foreign,omitempty"`
	// CutReports counts the entries of reports the kernel cut, of paths in
	// the run's directories: they have the op "cut", the kind "platform",
	// and no program, and may be another program's.
	CutReports int `json:"cut_reports,omitempty"`
	// ProxyOpen counts the requests of the proxy that had not ended when the
	// log was closed, a while after the proxy: the last line of each is
	// missing, a tunnel's net.close or a plain request's only line.
	ProxyOpen int `json:"proxy_open,omitempty"`
	// Unparsed counts the entries of reports that could not be read: they
	// have the op "unparsed", the kind "platform", and no program.
	Unparsed int `json:"unparsed,omitempty"`
	// KernelDelay says how long the kernel's reports took to reach asbx.
	KernelDelay *Delay `json:"kernel_delay_ms,omitempty"`
	// Incomplete is the trace's text, or says why the run ended early.
	Incomplete string `json:"incomplete,omitempty"`
}

// Delay is the median and the longest time, in milliseconds.
type Delay struct {
	Median float64 `json:"median"`
	Max    float64 `json:"max"`
}

// Limits of a log. A flood of operations must neither fill the disk nor the
// memory of asbx, and the writer must never make the run wait.
var (
	// MaxBytes bounds the file. What comes after is counted, not written.
	MaxBytes int64 = 1 << 30
	// maxPending bounds what waits in memory for a slow disk.
	maxPending = 64 << 20
	// flushEvery is how long a line waits at most before it is written.
	flushEvery = 250 * time.Millisecond
	// flushAt writes early when this much waits.
	flushAt = 1 << 20
)

// Writer appends to a log while a run goes. Add never waits for the disk; a
// goroutine writes what has come, whole lines only, at least every
// flushEvery. After a failed write, nothing more is written.
type Writer struct {
	path string
	f    *os.File

	mu      sync.Mutex
	pending []byte
	queued  int   // entries in pending
	written int   // entries in the file
	size    int64 // bytes written and pending
	count   Footer
	err     error
	closed  bool

	flushing sync.Mutex // one write to the file at a time
	wake     chan struct{}
	stop     chan struct{}
	done     chan struct{}
}

// Create makes the log at path, exclusively and never through a link, with
// mode 0600 because it names the owner's files and hosts, and writes its
// header. A log an earlier run left at path is replaced, as the trace is.
func Create(path string, h Header) (*Writer, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.IsDir() {
			return nil, fmt.Errorf("%s is a directory", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	h.Type, h.Schema = "header", Schema
	line, err := encode(h)
	if err == nil {
		_, err = f.Write(line)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	w := &Writer{path: path, f: f, size: int64(len(line)), wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{})}
	go w.loop()
	return w, nil
}

// Path is where the log is.
func (w *Writer) Path() string { return w.path }

// encode gives one line of JSON that holds no character a terminal acts on,
// so that the file itself can be shown with cat or tail: JSON escapes the
// control characters below space, and encode also escapes every other
// character that is not printable, such as DEL, the C1 controls, and the
// characters that reorder or hide text.
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return escapeUnprintable(b.Bytes()), nil
}

// escapeUnprintable writes every character of a line of JSON that is not
// printable as a \u escape, in one pass. Such a character stands only inside
// a JSON string, where the escape means the same.
func escapeUnprintable(line []byte) []byte {
	var out []byte // made at the first character to escape
	done := 0      // line[:done] is in out
	for i := 0; i < len(line); {
		r, n := utf8.DecodeRune(line[i:])
		if r == '\n' || unicode.IsPrint(r) {
			i += n
			continue
		}
		if out == nil {
			out = make([]byte, 0, len(line)+len(line)/2)
		}
		out = append(out, line[done:i]...)
		if r1, r2 := utf16.EncodeRune(r); r1 != unicode.ReplacementChar {
			out = appendU(appendU(out, r1), r2)
		} else {
			out = appendU(out, r)
		}
		i += n
		done = i
	}
	if out == nil {
		return line
	}
	return append(out, line[done:]...)
}

// appendU appends the JSON escape of a character of at most 16 bits.
func appendU(out []byte, r rune) []byte {
	const hex = "0123456789abcdef"
	return append(out, '\\', 'u', hex[r>>12&0xf], hex[r>>8&0xf], hex[r>>4&0xf], hex[r&0xf])
}

// Add queues an entry. It never waits for the disk.
func (w *Writer) Add(e Entry) {
	e.bound()
	line, err := encode(e)
	if err != nil {
		return // an Entry always encodes
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.err != nil {
		return
	}
	if w.size+int64(len(line)) > MaxBytes || len(w.pending)+len(line) > maxPending {
		w.count.Dropped++
		return
	}
	w.pending = append(w.pending, line...)
	w.queued++
	w.size += int64(len(line))
	w.count.Lines++
	if e.Verdict == event.Deny {
		w.count.Denied++
	}
	if e.Differs {
		w.count.Differs++
	}
	if e.Src == Kernel && e.Op == event.OpUnparsed {
		w.count.Unparsed++
	}
	if e.Src == Kernel && e.Op == event.OpCut {
		w.count.CutReports++
	}
	if len(w.pending) >= flushAt {
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

func (w *Writer) loop() {
	defer close(w.done)
	tick := time.NewTicker(flushEvery)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
		case <-w.wake:
		case <-w.stop:
			return
		}
		w.Flush()
	}
}

// Flush writes what waits.
func (w *Writer) Flush() {
	w.flushing.Lock()
	defer w.flushing.Unlock()
	w.mu.Lock()
	buf, queued, failed := w.pending, w.queued, w.err != nil
	w.pending, w.queued = nil, 0
	w.mu.Unlock()
	if failed || len(buf) == 0 {
		return
	}
	_, err := w.f.Write(buf)
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil {
		w.err = err
		return
	}
	w.written += queued
}

// Written is how many entries are in the file.
func (w *Writer) Written() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.written
}

// Counts says how many entries the log has, and how many of them are
// denials or differ from the policy.
func (w *Writer) Counts() Footer {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.count
}

// Err is the write that failed, if one did. The log stopped there.
func (w *Writer) Err() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

// Close writes what waits and the footer, with the counts filled in. It
// returns the write that failed, if one did; the log then has no footer.
func (w *Writer) Close(f Footer) error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return w.err
	}
	w.closed = true // what comes now is not written
	w.mu.Unlock()
	close(w.stop)
	<-w.done
	w.Flush()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err == nil {
		f.Type, f.Lines, f.Denied, f.Differs, f.Dropped, f.Unparsed, f.CutReports = "footer", w.written, w.count.Denied, w.count.Differs, w.count.Dropped, w.count.Unparsed, w.count.CutReports
		if f.Dropped > 0 {
			f.Incomplete = strings.TrimPrefix(f.Incomplete+"; "+fmt.Sprintf("the log reached its limit of %d bytes, so %d entries were not written", MaxBytes, f.Dropped), "; ")
		}
		line, err := encode(f)
		if err == nil {
			_, err = w.f.Write(line)
		}
		w.err = err
	}
	if err := w.f.Close(); w.err == nil {
		w.err = err
	}
	return w.err
}
