package seatbelt

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// collector follows the system log for one run's tag.
//
// The kernel drops sandbox reports in bursts when its log buffer is full, and
// says nothing about it (docs/FINDINGS.md). So a second sandboxed process, the
// heartbeat, causes a numbered, harmless denial every few milliseconds for as
// long as the run lasts. The first beat to arrive shows that the stream is
// live, a beat from after the run shows that everything before it has arrived,
// and a missing number shows that reports were lost in between. Reports arrive
// in order: of 583,000 on a busy machine, none was more than 1 ms late.
type collector struct {
	tag string
	// report receives each report as it arrives, with the kernel's time.
	report    func(time.Time, event.Record)
	log       *exec.Cmd
	heart     *exec.Cmd
	heartIn   io.Closer
	sent      chan int      // how often it had beaten when its input closed, 0 if it died
	closed    chan struct{} // the stream has ended
	firstBeat chan struct{}

	mu         sync.Mutex
	agg        aggregator
	beats      map[int]bool
	maxBeat    int
	lossEvents int
	// heartPID is the heartbeat's process: a beat from any other is a
	// denial of the run.
	heartPID int
	// foreign counts messages of other programs: those that hold the tag
	// inside a name, and those that name a path under one of roots.
	foreign int
	// roots are the directories the run can write to, folded: the reports
	// that name a path under one of them come too, so that one the kernel
	// cut, and that lost the tag, is seen. cut counts those.
	roots []string
	cut   int
}

const beatPath = "/private/tmp/asbx-beat-"

// heartScript beats until its standard input closes, prints how often, and goes
// on until it is killed, for at most half a minute. If asbx is gone, so that
// it cannot print, it beats a few more times and ends: log stream, writing
// those beats to asbx, then ends too.
const heartScript = `my ($prefix, $i, $in, $r) = (@ARGV, 0, "", "");
$| = 1; $SIG{PIPE} = "IGNORE";
sub beat { $i++; open(my $f, ">", "$prefix$i") and close($f); }
vec($in, 0, 1) = 1;
while (1) { beat(); last if select($r = $in, undef, undef, 0.005); }
my $more = (print "$i\n") ? 6000 : 20;
for (1..$more) { select(undef, undef, undef, 0.005); beat(); }`

// ownGroup keeps Ctrl-C in the terminal away from the collector, which must
// outlive the command to record its last operations.
var ownGroup = &syscall.SysProcAttr{Setpgid: true}

// startCollector returns once the stream is live. A signal on signals stops
// it before that.
func startCollector(tag string, roots []string, report func(time.Time, event.Record), signals <-chan os.Signal) (_ *collector, err error) {
	c := &collector{tag: tag, report: report, closed: make(chan struct{}), firstBeat: make(chan struct{}), beats: map[int]bool{}, sent: make(chan int, 1)}
	roots = cutRoots(roots)
	for _, root := range roots {
		c.roots = append(c.roots, glob.Fold(root))
	}
	c.log = exec.Command("/usr/bin/log", "stream", "--style", "ndjson", "--predicate", predicate(tag, roots))
	c.log.SysProcAttr = ownGroup
	out, err := c.log.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := c.log.Start(); err != nil {
		return nil, fmt.Errorf("log stream: %w", err)
	}
	go c.read(out)

	profile := fmt.Sprintf(`(version 1)(allow default)(deny file-write-create (regex "^%s%s-[0-9]*$") (with message "%s"))`, beatPath, tag, tag)
	c.heart = exec.Command(sandboxExec, "-p", profile, "/usr/bin/perl", "-e", heartScript, beatPath+tag+"-")
	c.heart.SysProcAttr = ownGroup
	c.heartIn, err = c.heart.StdinPipe()
	heartOut, err2 := c.heart.StdoutPipe()
	if err = errors.Join(err, err2); err == nil {
		// No report is taken for a beat before the heartbeat's process is
		// known.
		c.mu.Lock()
		if err = c.heart.Start(); err == nil {
			c.heartPID = c.heart.Process.Pid
		}
		c.mu.Unlock()
	}
	if err != nil {
		c.stopLog()
		return nil, fmt.Errorf("heartbeat: %w", err)
	}
	go func() {
		n := 0
		fmt.Fscanln(heartOut, &n)
		c.sent <- n
	}()
	select {
	case <-c.firstBeat:
		return c, nil
	case <-c.closed:
		err = errors.New("log stream ended early")
	case <-c.sent:
		err = errors.New("the heartbeat ended early")
	case <-time.After(20 * time.Second):
		err = errors.New("the system log never became readable")
	case sig := <-signals:
		err = fmt.Errorf("interrupted by %v before the command started", sig)
	}
	c.stopHeart()
	c.stopLog()
	return nil, err
}

// predicate selects the kernel's reports that hold the tag, and those that
// name a path under one of roots, whatever the case.
func predicate(tag string, roots []string) string {
	if len(roots) == 0 {
		return fmt.Sprintf(`processID == 0 AND sender == "Sandbox" AND eventMessage CONTAINS "%s"`, tag)
	}
	clauses := []string{fmt.Sprintf(`eventMessage CONTAINS "%s"`, tag)}
	for _, root := range roots {
		// In a quoted string of a predicate, only a backslash and a quote
		// need an escape; %@ and $name stand for themselves.
		quoted := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(root + "/")
		clauses = append(clauses, fmt.Sprintf(`eventMessage CONTAINS[c] "%s"`, quoted))
	}
	return fmt.Sprintf(`processID == 0 AND sender == "Sandbox" AND (%s)`, strings.Join(clauses, " OR "))
}

// cutRoots keeps the directories under which a cut report is looked for:
// absolute, at least two levels deep, printable, and not inside another.
func cutRoots(dirs []string) []string {
	var roots []string
	for _, d := range dirs {
		d = strings.TrimSuffix(d, "/")
		if !strings.HasPrefix(d, "/") || strings.Count(d, "/") < 2 || !utf8.ValidString(d) || strings.ContainsFunc(d, func(r rune) bool { return !unicode.IsPrint(r) }) {
			continue
		}
		roots = append(roots, d)
	}
	slices.Sort(roots)
	roots = slices.Compact(roots)
	return slices.DeleteFunc(roots, func(d string) bool {
		return slices.ContainsFunc(roots, func(o string) bool { return strings.HasPrefix(d, o+"/") })
	})
}

// cutReport reports whether a message without the tag is a report the kernel
// cut, of a path under one of the roots. The kernel keeps about 1,000
// characters and ends the message with "<…>". Whatever stands before the
// path counts for nothing: some operations write "path:" there.
func (c *collector) cutReport(msg string) bool {
	if !strings.HasSuffix(msg, "<…>") || utf8.RuneCountInString(msg) < 900 || !reportStart.MatchString(msg) {
		return false
	}
	folded := glob.Fold(msg)
	return slices.ContainsFunc(c.roots, func(root string) bool { return strings.Contains(folded, root+"/") })
}

func (c *collector) read(out io.Reader) {
	defer close(c.closed)
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		c.line(sc.Bytes())
	}
}

func (c *collector) line(line []byte) {
	var m struct {
		EventMessage string `json:"eventMessage"`
		EventType    string `json:"eventType"`
		Timestamp    string `json:"timestamp"`
	}
	if !bytes.HasPrefix(line, []byte("{")) {
		return
	}
	var r event.Record
	if json.Unmarshal(line, &m) != nil && json.Unmarshal(caretEscapes(line), &m) != nil {
		// What log stream wrote cannot be read, so nothing in it can be
		// trusted: it is kept whole, as a denial.
		r = event.Record{RawOp: event.OpUnparsed, Arg: "unreadable: " + string(line[:min(len(line), 4096)]), Verdict: event.Deny, Count: 1}
	} else {
		// A gap that log stream reports carries no tag: it is counted
		// before the tag is looked at.
		if m.EventType == "lossEvent" {
			c.keep(m.EventType, event.Record{})
			return
		}
		body, ours := stripTag(m.EventMessage, c.tag)
		if !ours {
			cut := c.cutReport(m.EventMessage)
			c.mu.Lock()
			if cut {
				c.cut++
			} else {
				c.foreign++
			}
			c.mu.Unlock()
			// It goes to the access log, not into the record of the run.
			if cut && c.report != nil {
				c.report(reportTime(m.Timestamp), event.Record{RawOp: event.OpCut, Arg: m.EventMessage, Verdict: event.Deny, Count: 1})
			}
			return
		}
		var ok bool
		if r, ok = parseReport(body); !ok {
			r = event.Record{RawOp: event.OpUnparsed, Arg: body, Verdict: event.Deny, Count: 1}
		}
	}
	if !c.keep(m.EventType, r) {
		return
	}
	if c.report != nil {
		c.report(reportTime(m.Timestamp), r)
	}
}

// keep counts heartbeats and gaps, and adds everything else to the record.
func (c *collector) keep(eventType string, r event.Record) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if eventType == "lossEvent" {
		c.lossEvents++
		return false
	}
	if n, ok := strings.CutPrefix(r.Arg, beatPath+c.tag+"-"); ok && r.PID == c.heartPID && r.RawOp == "file-write-create" && r.Verdict == event.Deny {
		i, _ := strconv.Atoi(n)
		if len(c.beats) == 0 {
			close(c.firstBeat)
		}
		c.beats[i] = true
		c.maxBeat = max(c.maxBeat, i)
		return false
	}
	c.agg.add(r)
	return true
}

// caretEscapes rewrites the escapes log stream writes for DEL and other
// control characters, such as \^?, which JSON does not have, as \u escapes.
func caretEscapes(line []byte) []byte {
	out := make([]byte, 0, len(line))
	for i := 0; i < len(line); i++ {
		if line[i] != '\\' || i+1 == len(line) {
			out = append(out, line[i])
			continue
		}
		if line[i+1] == '^' && i+2 < len(line) && line[i+2] >= '?' && line[i+2] <= '_' {
			out = fmt.Appendf(out, `\u%04x`, line[i+2]^0x40)
			i += 2
			continue
		}
		out = append(out, line[i], line[i+1])
		i++
	}
	return out
}

// reportTime reads the time log stream gives a message, such as
// "2027-01-01 19:45:45.641979-0500". Without one, the report is from now.
func reportTime(s string) time.Time {
	t, err := time.Parse("2006-01-02 15:04:05.999999-0700", s)
	if err != nil {
		return time.Now()
	}
	return t
}

// collected is everything one run left in the log.
type collected struct {
	records          []event.Record
	beats, beatsLost int
	incomplete       string // why records may be missing something
	foreign, cut     int
}

// finish waits for the last reports, stops the stream, and returns everything.
func (c *collector) finish() collected {
	c.heartIn.Close()
	sent := <-c.sent
	arrived := func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.maxBeat > sent
	}
	for deadline := time.Now().Add(30 * time.Second); sent > 0 && !arrived() && time.Now().Before(deadline); {
		time.Sleep(2 * time.Millisecond)
	}
	confirmed := arrived()
	c.stopHeart()
	c.stopLog()

	c.mu.Lock()
	defer c.mu.Unlock()
	out := collected{records: c.agg.records, beats: sent, foreign: c.foreign, cut: c.cut}
	// Beats before the stream went live were never going to arrive.
	first := sent + 1
	for i := range c.beats {
		first = min(first, i)
	}
	for i := first; i <= c.maxBeat; i++ {
		if !c.beats[i] {
			out.beatsLost++
		}
	}
	switch {
	case sent == 0:
		out.incomplete = "the heartbeat stopped early, so lost reports would go unnoticed"
	case !confirmed:
		out.incomplete = "the end of the log was not confirmed"
	case c.lossEvents > 0:
		out.incomplete = fmt.Sprintf("the system log reported %d gaps", c.lossEvents)
	case out.beatsLost > 0:
		out.incomplete = fmt.Sprintf("the kernel dropped log messages: %d of %d heartbeats lost", out.beatsLost, sent-first+1)
	}
	if c.cut > 0 {
		cut := fmt.Sprintf("the kernel cut %d report(s) of paths in the run's directories, which are only in the access log", c.cut)
		out.incomplete = strings.TrimPrefix(out.incomplete+"; "+cut, "; ")
	}
	return out
}

func (c *collector) stopHeart() {
	c.heart.Process.Kill()
	c.heart.Wait()
}

func (c *collector) stopLog() {
	c.log.Process.Kill()
	<-c.closed
	c.log.Wait()
}
