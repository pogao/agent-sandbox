package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/backend"
	"github.com/pogao/agent-sandbox/internal/backend/seatbelt"
	"github.com/pogao/agent-sandbox/internal/event"
)

// logLevel reads --log and --report-allows, which means --log all.
func logLevel(flag string, reportAllows bool) (string, error) {
	switch {
	case reportAllows && flag != "" && flag != accesslog.All:
		return "", fmt.Errorf("--report-allows means --log all, not --log %s", flag)
	case reportAllows:
		return accesslog.All, nil
	case flag == "":
		return accesslog.Denied, nil
	case flag == accesslog.Denied || flag == accesslog.All:
		return flag, nil
	}
	return "", fmt.Errorf("--log %q: want denied or all", flag)
}

// accessLog feeds the access log of one run: the kernel's reports and the
// proxy's requests, as they arrive.
type accessLog struct {
	w *accesslog.Writer

	mu sync.Mutex
	// trace holds the ports that tell how a connection reads.
	trace event.Trace
	// opensPorts says that the busy ports were found before the run.
	// Otherwise a refused port is looked at when it is first refused, as the
	// trace does after the run.
	opensPorts bool
	checked    map[int]bool
	listened   map[int]bool
	delay      delays
}

// openAccessLog creates the log before anything runs. Without it, nothing
// runs.
func (s *session) openAccessLog(mode backend.Mode, level, policyHash string) (*accessLog, error) {
	w, err := accesslog.Create(filepath.Join(s.out, accesslog.FileName), accesslog.Header{
		Mode: string(mode), Level: level, Start: time.Now(),
		Home: s.dirs.Home, RealHome: s.dirs.RealHome, Workspace: s.dirs.Workspace, Tmp: s.dirs.Tmp, PolicyHash: policyHash,
	})
	if err != nil {
		return nil, fmt.Errorf("the access log cannot be created, so the run does not start: %w", err)
	}
	return &accessLog{w: w, checked: map[int]bool{}, listened: map[int]bool{}}, nil
}

// ports says which loopback ports are the run's own and which belong to
// other programs.
func (l *accessLog) ports(plumbing, busy []int, opensPorts bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.trace.PlumbingPorts, l.trace.BusyPorts, l.opensPorts = plumbing, slices.Clone(busy), opensPorts
}

// kernel logs one report of the kernel.
func (l *accessLog) kernel(at time.Time, r event.Record) {
	l.mu.Lock()
	l.delay.add(time.Since(at))
	if !l.opensPorts {
		for _, port := range event.RefusedPorts([]event.Record{r}) {
			if !l.checked[port] {
				l.checked[port] = true
				if seatbelt.PortInUse(port) {
					l.trace.BusyPorts = append(l.trace.BusyPorts, port)
				}
			}
		}
	}
	event.Listened(r, l.listened)
	e := l.trace.EventOf(r, l.listened)
	l.mu.Unlock()
	entry := accesslog.Entry{T: at, Src: accesslog.Kernel, Kind: string(e.Kind), Target: e.Target, Verdict: r.Verdict, Proc: r.Proc, PID: r.PID, Op: r.RawOp}
	if r.Count > 1 {
		entry.Count = r.Count
	}
	l.w.Add(entry)
}

// proxy logs one line of the proxy.
func (l *accessLog) proxy(e accesslog.Entry) {
	l.w.Add(e)
}

// close writes the footer and returns the line that ends the run's output.
func (l *accessLog) close(res *backend.Result, runErr error) string {
	f := accesslog.Footer{End: time.Now()}
	if res != nil {
		f.ExitCode, f.Heartbeats, f.HeartbeatsLost, f.Incomplete = res.ExitCode, res.Heartbeats, res.HeartbeatsLost, res.Incomplete
	}
	if runErr != nil {
		var code exitCode
		if !errors.As(runErr, &code) {
			f.Incomplete = "asbx stopped early: " + runErr.Error()
		}
	}
	l.mu.Lock()
	f.KernelDelay = l.delay.summary()
	l.mu.Unlock()
	err := l.w.Close(f)
	c := l.w.Counts()
	if err != nil {
		return fmt.Sprintf("asbx: the access log stopped after %d entries, because a write failed (%v); the run went on. %s has what was written\n", l.w.Written(), err, l.w.Path())
	}
	line := fmt.Sprintf("asbx: %d entries in the access log, %d of them denied: %s", c.Lines, c.Denied, l.w.Path())
	if c.Dropped > 0 {
		line += fmt.Sprintf("; %d more were not written, because the log reached its limit", c.Dropped)
	}
	return line + "\n"
}

// delays counts how long the kernel's reports took to arrive, by tenths of
// a millisecond up to two seconds.
type delays struct {
	n     int
	max   time.Duration
	tenth [20001]int // the last one counts everything longer
}

func (d *delays) add(x time.Duration) {
	x = max(x, 0)
	d.n++
	d.max = max(d.max, x)
	d.tenth[min(int(x/(100*time.Microsecond)), len(d.tenth)-1)]++
}

// summary gives the median to a tenth of a millisecond, at most 2000, and the
// longest delay exactly.
func (d *delays) summary() *accesslog.Delay {
	if d.n == 0 {
		return nil
	}
	half, seen := (d.n+1)/2, 0
	for i, c := range d.tenth {
		if seen += c; seen >= half {
			return &accesslog.Delay{Median: float64(i) / 10, Max: float64(d.max.Microseconds()) / 1000}
		}
	}
	return nil
}
