package main

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/backend"
	"github.com/pogao/agent-sandbox/internal/backend/seatbelt"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/lint"
	"github.com/pogao/agent-sandbox/internal/netproxy"
	"github.com/pogao/agent-sandbox/internal/policy"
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
	case flag == accesslog.Denied || flag == accesslog.Actions || flag == accesslog.All:
		return flag, nil
	}
	return "", fmt.Errorf("--log %q: want denied, actions, or all", flag)
}

// accessLog feeds the access log of one run: the kernel's reports and the
// proxy's requests, as they arrive.
type accessLog struct {
	w         *accesslog.Writer
	p         *policy.Policy
	observe   bool
	anonymous bool

	mu sync.Mutex
	// decided holds what Decide said, once for each distinct event.
	decided map[decisionKey]decision
	// trace holds the ports that tell how a connection reads.
	trace event.Trace
	// opensPorts says that the busy ports were found before the run.
	// Otherwise a refused port is looked at when it is first refused, as the
	// trace does after the run.
	opensPorts bool
	checked    map[int]bool
	listened   map[int]bool
	delay      delays
	proxyOpen  int // requests of the proxy that had not ended when it closed
	// watched holds the paths of allowed writes that other programs act on
	// later, as the kernel reported them, for the run's last line.
	watched watchedPaths
}

// openAccessLog creates the log before anything runs. Without it, nothing
// runs.
func (s *session) openAccessLog(mode backend.Mode, p *policy.Policy, level, policyHash string) (*accessLog, error) {
	w, err := accesslog.Create(filepath.Join(s.out, accesslog.FileName), accesslog.Header{
		Mode: string(mode), Level: level, Start: time.Now(),
		Home: s.dirs.Home, RealHome: s.dirs.RealHome, Workspace: s.dirs.Workspace, Tmp: s.dirs.Tmp, PolicyHash: policyHash,
	})
	if err != nil {
		return nil, fmt.Errorf("the access log cannot be created, so the run does not start: %w", err)
	}
	return &accessLog{w: w, p: p, observe: mode == backend.Observe, anonymous: s.anonymous,
		decided: map[decisionKey]decision{}, checked: map[int]bool{}, listened: map[int]bool{}}, nil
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
	var d decision
	switch r.RawOp {
	case event.OpUnparsed, event.OpCut:
		// A report that was not read says nothing known about what decided
		// it.
	default:
		d = l.decide(e)
	}
	l.mu.Unlock()
	entry := accesslog.Entry{T: at, Src: accesslog.Kernel, Kind: string(e.Kind), Target: e.Target, Verdict: r.Verdict, Proc: r.Proc, PID: r.PID, Op: r.RawOp}
	if r.Count > 1 {
		entry.Count = r.Count
	}
	d.fill(&entry)
	if entry.Watched {
		l.mu.Lock()
		l.watched.add(e.Target)
		l.mu.Unlock()
	}
	l.w.Add(entry)
}

// proxy logs one line of the proxy, with what decided when it is a decision.
func (l *accessLog) proxy(entry accesslog.Entry) {
	if entry.Verdict != "" {
		l.mu.Lock()
		e := l.trace.EventOf(event.Record{RawOp: entry.Op, Arg: entry.Target, Verdict: entry.Verdict}, nil)
		d := l.decide(e)
		l.mu.Unlock()
		d.fill(&entry)
		if l.observe && entry.Kind == string(event.NetConnect) {
			host, _, _ := net.SplitHostPort(entry.Target)
			entry.Receiver = lint.ReceiverKind(host)
		}
	}
	l.w.Add(entry)
}

// decision is what the log says decided an event.
type decision struct {
	by, rule, origin string
	differs, watched bool
}

func (d decision) fill(e *accesslog.Entry) {
	e.By, e.Rule, e.Origin, e.Differs, e.Watched = d.by, d.rule, d.origin, d.differs, d.watched
}

// decisionKey holds everything of an event that Decide looks at, and the
// verdict.
type decisionKey struct {
	kind    event.Kind
	target  string
	busy    bool
	op      string
	verdict event.Verdict
}

// by names the kinds of thing that decide, in the log's words.
var by = map[policy.Reason]string{
	policy.ByAllow: "rule", policy.ByDeny: "rule", policy.ByFloor: "sensitive list", policy.ByGuard: "guarded list",
	policy.NotNeeded: "not needed", policy.ByDefault: "no rule", policy.Uncontrolled: "not controlled", policy.NoVocabulary: "baseline",
}

// decide asks Decide once for each distinct event. The caller holds l.mu.
func (l *accessLog) decide(e event.Event) decision {
	key := decisionKey{e.Kind, e.Target, e.Busy, "", e.Verdict}
	switch e.RawOp { // the operations Decide tells apart
	case event.OpUnlink, event.OpCreate, event.OpProxyPaid, event.OpProxyLocal, event.OpProxyHandshake, event.OpProxyEncryptedHello, event.OpProxyHandshakeSeen:
		key.op = e.RawOp
	}
	if d, ok := l.decided[key]; ok {
		return d
	}
	d := l.judge(e)
	if len(e.Target) > accesslog.MaxTarget {
		return d // a name that long is not kept
	}
	if len(l.decided) >= maxDecided {
		clear(l.decided) // and start again
	}
	l.decided[key] = d
	return d
}

// maxDecided bounds the cache of decisions: with targets of at most 4,096
// bytes, it holds at most about 40 MB, and much less for ordinary names.
const maxDecided = 10000

// judge says what decided an event and whether Decide agrees with what
// happened. Some refusals are not the policy's: those of --anonymous, and
// those of the proxy's check of names that lead to this machine. In observe
// mode the policy holds only what is denied in every mode, so it names only
// those; the rest of what observe mode refuses is its own.
func (l *accessLog) judge(e event.Event) decision {
	denied := e.Verdict == event.Deny
	switch {
	case denied && l.anonymous && e.Kind == event.FSRead && seatbelt.Telltale(e.Target):
		return decision{by: "--anonymous"}
	case e.RawOp == event.OpProxyLocal:
		return decision{by: "local address"}
	case e.RawOp == event.OpProxyHandshake:
		return decision{by: "handshake check"}
	}
	d := policy.Decide(l.p, e)
	out := decision{by: by[d.Reason], rule: d.Rule, watched: d.Watched}
	if d.Origin != (policy.Origin{}) {
		out.origin = d.Origin.String()
	}
	if l.observe {
		switch {
		case !denied:
			return decision{}
		case d.Reason == policy.ByFloor || d.Reason == policy.ByDeny:
			return out
		}
		if g, ok := guardedRead(l.p, e); ok {
			return decision{by: by[policy.ByGuard], rule: "guarded " + g.Text, origin: g.Origin.String()}
		}
		return decision{by: "observe"}
	}
	switch e.Kind {
	case event.FSRead, event.FSWrite, event.FSMeta, event.NetConnect, event.NetListen, event.ProcExec:
		out.differs = d.Allow == denied
	}
	return out
}

// guardedRead returns the place of the guarded list that a read lies in, for
// observe mode, which refuses those reads.
func guardedRead(p *policy.Policy, e event.Event) (policy.Rule, bool) {
	if e.Kind != event.FSRead {
		return policy.Rule{}, false
	}
	for _, g := range p.Guarded {
		if !g.WriteOnly && g.Path.Match(e.Target) {
			return g.Rule, true
		}
	}
	return policy.Rule{}, false
}

// close writes the footer and returns the line that ends the run's output.
func (l *accessLog) close(res *backend.Result, runErr error) string {
	f := accesslog.Footer{End: time.Now()}
	if res != nil {
		f.ExitCode, f.Heartbeats, f.HeartbeatsLost, f.Incomplete, f.Foreign = res.ExitCode, res.Heartbeats, res.HeartbeatsLost, res.Incomplete, res.Foreign
	}
	if runErr != nil {
		var code exitCode
		if !errors.As(runErr, &code) {
			f.Incomplete = strings.TrimPrefix(f.Incomplete+"; asbx stopped early: "+runErr.Error(), "; ")
		}
	}
	l.mu.Lock()
	f.KernelDelay = l.delay.summary()
	f.ProxyOpen = l.proxyOpen
	l.mu.Unlock()
	err := l.w.Close(f)
	c := l.w.Counts()
	if err != nil {
		return fmt.Sprintf("asbx: the access log stopped after %d entries, because a write failed (%v); the run went on. %s has what was written\n", l.w.Written(), err, l.w.Path())
	}
	line := fmt.Sprintf("asbx: %d entries in the access log, %d of them denied", c.Lines, c.Denied)
	if c.Differs > 0 {
		line += fmt.Sprintf(", %d where the sandbox did not do what the policy says (please report this)", c.Differs)
	}
	line += ": " + l.w.Path()
	if c.Unparsed > 0 {
		line += "; " + accesslog.UnparsedText(c.Unparsed)
	}
	if c.CutReports > 0 {
		line += "; " + accesslog.CutText(c.CutReports)
	}
	if f.ProxyOpen > 0 {
		line += "; " + accesslog.ProxyOpenText(f.ProxyOpen)
	}
	if c.Dropped > 0 {
		line += fmt.Sprintf("; %d more were not written, because the log reached its limit", c.Dropped)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	lossy := f.Incomplete != "" || f.HeartbeatsLost > 0 || c.CutReports > 0
	return line + "\n" + l.watched.line(l.p.Dirs, filepath.Dir(l.w.Path()), lossy)
}

// watchedPaths are the distinct paths of watched writes, up to a limit.
type watchedPaths struct {
	paths map[string]bool
	order []string
	more  bool // a path beyond the limit came
}

// maxWatched bounds the paths kept for the last line; the log has them all.
const maxWatched = 1000

func (w *watchedPaths) add(target string) {
	switch {
	case w.paths[target]:
	case len(w.order) >= maxWatched:
		w.more = true
	default:
		if w.paths == nil {
			w.paths = map[string]bool{}
		}
		w.paths[target] = true
		w.order = append(w.order, target)
	}
}

// line names the watched paths, built from the kernel's reports alone: asbx
// opens no file of the workspace for it. Every name is shown so that it does
// nothing to a terminal. lossy says that the kernel lost some reports, so the
// list may lack some paths.
func (w *watchedPaths) line(d policy.Dirs, dir string, lossy bool) string {
	n := len(w.order)
	if n == 0 {
		return ""
	}
	const most = 10
	names := make([]string, 0, min(n, most))
	for _, t := range w.order[:min(n, most)] {
		short := d.Short(t)
		if rest, ok := strings.CutPrefix(short, "${workspace}/"); ok {
			short = rest
		}
		names = append(names, accesslog.Show(short))
	}
	count, files, text := strconv.Itoa(n), "files", strings.Join(names, ", ")
	switch {
	case w.more:
		count, text = "more than "+count, text+", and more"
	case n > len(names):
		text += fmt.Sprintf(", and %d more", n-len(names))
	case n == 1:
		files = "file"
	}
	if lossy {
		if !w.more {
			count = "at least " + count
		}
		text += "; some reports of the kernel were lost, so the list may lack some"
	}
	return fmt.Sprintf("asbx: the run changed %s %s that other programs act on later: %s; asbx log --watched %s lists them\n", count, files, text, accesslog.Show(dir))
}

// closeProxy closes the proxy, which waits a while for the last lines of the
// tunnels and requests still open, and keeps the number of those that had not
// ended for the footer.
func (l *accessLog) closeProxy(p *netproxy.Proxy) {
	p.Close()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.proxyOpen = p.Running()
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
