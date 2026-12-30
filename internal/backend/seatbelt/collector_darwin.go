package seatbelt

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pogao/agent-sandbox/internal/event"
)

// collector follows the system log for one run's tag.
//
// The kernel drops sandbox reports in bursts when its log buffer is full, and
// says nothing about it (docs/FINDINGS.md). So a second sandboxed process, the
// heartbeat, causes a numbered, harmless denial every few milliseconds for as
// long as the run lasts. The first beat to arrive shows that the stream is
// live, one of the last shows that everything before it has arrived, and a
// missing number shows that reports were lost in between.
type collector struct {
	tag       string
	log       *exec.Cmd
	heart     *exec.Cmd
	heartIn   io.Closer
	heartOut  *bytes.Buffer
	closed    chan struct{}
	firstBeat chan struct{}

	mu         sync.Mutex
	agg        aggregator
	beats      map[int]bool
	maxBeat    int
	lossEvents int
	lastReport time.Time
}

const (
	beatPath = "/private/tmp/asbx-beat-"
	// tailBeats are sent after the run, so that losing one of them does not
	// matter.
	tailBeats = 20
	// quiet is how long the log must stay silent after a tail beat. Reports
	// from different processors can arrive slightly out of order.
	quiet = 150 * time.Millisecond
)

// heartScript beats until its standard input closes, then prints how often.
const heartScript = `my ($prefix, $tail, $i, $in, $r) = (@ARGV, 0, "", "");
sub beat { $i++; open(my $f, ">", "$prefix$i") and close($f); }
vec($in, 0, 1) = 1;
while (1) { beat(); last if select($r = $in, undef, undef, 0.005); }
for (1..$tail) { select(undef, undef, undef, 0.005); beat(); }
print "$i\n";`

// ownGroup keeps Ctrl-C in the terminal away from the collector, which must
// outlive the command to record its last operations.
var ownGroup = &syscall.SysProcAttr{Setpgid: true}

func startCollector(tag string) (_ *collector, err error) {
	c := &collector{tag: tag, closed: make(chan struct{}), firstBeat: make(chan struct{}), beats: map[int]bool{}, heartOut: new(bytes.Buffer)}
	c.log = exec.Command("/usr/bin/log", "stream", "--style", "ndjson", "--predicate",
		fmt.Sprintf(`sender == "Sandbox" AND eventMessage CONTAINS "%s"`, tag))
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
	c.heart = exec.Command(sandboxExec, "-p", profile, "/usr/bin/perl", "-e", heartScript, beatPath+tag+"-", strconv.Itoa(tailBeats))
	c.heart.SysProcAttr = ownGroup
	c.heart.Stdout = c.heartOut
	if c.heartIn, err = c.heart.StdinPipe(); err == nil {
		err = c.heart.Start()
	}
	if err != nil {
		c.stopLog()
		return nil, fmt.Errorf("heartbeat: %w", err)
	}
	select {
	case <-c.firstBeat:
		return c, nil
	case <-c.closed:
		err = errors.New("log stream ended early")
	case <-time.After(20 * time.Second):
		err = errors.New("the system log never became readable")
	}
	c.heartIn.Close()
	c.heart.Wait()
	c.stopLog()
	return nil, err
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
	}
	if !bytes.HasPrefix(line, []byte("{")) || json.Unmarshal(line, &m) != nil {
		return
	}
	body, _ := stripTag(m.EventMessage, c.tag)
	r, ok := parseReport(body)
	if !ok {
		r = event.Record{RawOp: "unparsed", Arg: body, Verdict: event.Deny, Count: 1}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if m.EventType == "lossEvent" {
		c.lossEvents++
		return
	}
	if n, ok := strings.CutPrefix(r.Arg, beatPath+c.tag+"-"); ok {
		i, _ := strconv.Atoi(n)
		if len(c.beats) == 0 {
			close(c.firstBeat)
		}
		c.beats[i] = true
		c.maxBeat = max(c.maxBeat, i)
		return
	}
	c.agg.add(r)
	c.lastReport = time.Now()
}

// collected is everything one run left in the log.
type collected struct {
	records          []event.Record
	beats, beatsLost int
	incomplete       string // why records may be missing something
}

// finish waits for the last reports, stops the stream, and returns everything.
func (c *collector) finish() collected {
	c.heartIn.Close()
	heartErr := c.heart.Wait()
	sent, _ := strconv.Atoi(strings.TrimSpace(c.heartOut.String()))

	arrived := false
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		c.mu.Lock()
		arrived = sent > 0 && c.maxBeat > sent-tailBeats
		still := time.Since(c.lastReport) >= quiet
		c.mu.Unlock()
		if arrived && still {
			break
		}
		if sent == 0 {
			break
		}
	}
	time.Sleep(quiet / 3) // the last tail beats
	c.stopLog()

	c.mu.Lock()
	defer c.mu.Unlock()
	out := collected{records: c.agg.records, beats: sent}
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
		out.incomplete = fmt.Sprintf("the heartbeat stopped early (%v), so lost reports would go unnoticed", heartErr)
	case !arrived:
		out.incomplete = "the end of the log was not confirmed"
	case c.lossEvents > 0:
		out.incomplete = fmt.Sprintf("the system log reported %d gaps", c.lossEvents)
	case out.beatsLost > 0:
		out.incomplete = fmt.Sprintf("the kernel dropped log messages: %d of %d heartbeats lost", out.beatsLost, sent-first+1)
	}
	return out
}

func (c *collector) stopLog() {
	c.log.Process.Kill()
	<-c.closed
	c.log.Wait()
}
