package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/event"
)

const logUsage = "log [--follow] [--verdict allow|deny] [--kind KIND]... [--proc NAME] [--watched] [--hosts] DIR|FILE"

// followEvery is how often --follow looks for more.
var followEvery = 200 * time.Millisecond

// logFilter says which entries to print.
type logFilter struct {
	verdict string
	kinds   []string
	proc    string
	// watched keeps only the writes to files that other programs act on later.
	watched bool
}

func (f logFilter) keep(e *accesslog.Entry) bool {
	if f.verdict != "" && string(e.Verdict) != f.verdict || f.watched && !e.Watched {
		return false
	}
	if f.proc != "" && e.Proc != f.proc {
		return false
	}
	if len(f.kinds) == 0 {
		return true
	}
	// "fs" stands for every kind of file access, "net" for every kind of
	// network access.
	family, _, _ := strings.Cut(e.Kind, ".")
	return slices.Contains(f.kinds, e.Kind) || slices.Contains(f.kinds, family)
}

func logCommand(args []string) error {
	fs := newFlags()
	follow := fs.Bool("follow", false, "")
	verdict := fs.String("verdict", "", "")
	var kinds list
	fs.Var(&kinds, "kind", "")
	proc := fs.String("proc", "", "")
	watched := fs.Bool("watched", false, "")
	hosts := fs.Bool("hosts", false, "")
	paths, err := parse(fs, logUsage, args)
	if err != nil {
		return err
	}
	if len(paths) != 1 {
		return usageError(logUsage)
	}
	if *verdict != "" && *verdict != "allow" && *verdict != "deny" {
		return fmt.Errorf("--verdict %q: want allow or deny", *verdict)
	}
	if *hosts && *follow {
		return errors.New("--hosts sums up a whole log, so it does not go with --follow")
	}
	path := paths[0]
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		path = filepath.Join(path, accesslog.FileName)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	return printLog(out, f, logFilter{*verdict, kinds, *proc, *watched}, *follow, *hosts)
}

// printLog prints a log, or follows it until its footer. Nothing of the run is
// printed as it is unless it is plain printable text.
func printLog(out *bufio.Writer, r io.Reader, filter logFilter, follow, hosts bool) error {
	rd := accesslog.NewReader(r)
	var sum hostSums
	var footer bool
	var unparsed, cut int
	var homes event.Homes
	for {
		it, err := rd.Next()
		if err == io.EOF {
			if follow && !footer {
				out.Flush()
				time.Sleep(followEvery)
				continue
			}
			break
		}
		if err != nil {
			return err
		}
		if it.Entry != nil && it.Entry.Src == accesslog.Kernel {
			// whatever the filter; the footer counts them too
			switch it.Entry.Op {
			case event.OpUnparsed:
				unparsed++
			case event.OpCut:
				cut++
			}
		}
		switch {
		case it.Header != nil:
			homes = it.Header.Homes()
			fmt.Fprintln(out, it.Header.Text())
		case it.Footer != nil:
			footer = true
			if hosts {
				sum.print(out, homes)
			}
			fmt.Fprintln(out, it.Footer.Text(homes))
		case it.Entry != nil && hosts && it.Entry.Kind == accesslog.KindClose:
			sum.close(it.Entry) // counted when the filter keeps its net.connect
		case it.Entry != nil && filter.keep(it.Entry):
			if hosts {
				sum.add(it.Entry)
			} else {
				fmt.Fprintln(out, it.Entry.Text(homes))
			}
		case it.Bad != nil:
			fmt.Fprintln(out, it.BadText(homes))
		}
		if footer && follow {
			break
		}
	}
	if it, ok := rd.Rest(); ok {
		fmt.Fprintln(out, it.BadText(homes))
	}
	if !footer {
		if hosts {
			sum.print(out, homes)
		}
		fmt.Fprintln(out, "asbx: the log has no footer: the run still goes, or asbx was stopped before it could finish the log, so the last entries may be missing")
		if unparsed > 0 {
			fmt.Fprintln(out, "asbx: so far "+accesslog.UnparsedText(unparsed))
		}
		if cut > 0 {
			fmt.Fprintln(out, "asbx: so far "+accesslog.CutText(cut))
		}
	}
	return nil
}

// hostSums sums up the connections to each host.
type hostSums map[string]*hostSum

type hostSum struct {
	allowed, denied int
	sent, received  int64
	// open holds the tunnels of the proxy whose closing line has not come.
	open map[int64]bool
}

func (s *hostSums) add(e *accesslog.Entry) {
	if !strings.HasPrefix(e.Kind, "net.") || e.Kind == string(event.NetListen) {
		return
	}
	if *s == nil {
		*s = hostSums{}
	}
	h := (*s)[e.Target]
	if h == nil {
		h = &hostSum{open: map[int64]bool{}}
		(*s)[e.Target] = h
	}
	switch e.Verdict {
	case event.Allow:
		h.allowed++
	case event.Deny:
		h.denied++
	}
	if e.Src == accesslog.Proxy && e.Kind == string(event.NetConnect) && e.Verdict == event.Allow && e.Conn != 0 {
		h.open[e.Conn] = true
	}
	h.sent += e.Sent
	h.received += e.Received
}

// close adds the bytes of a tunnel to its host, if its net.connect was added.
func (s hostSums) close(e *accesslog.Entry) {
	if h := s[e.Target]; h != nil && h.open[e.Conn] {
		delete(h.open, e.Conn)
		h.sent += e.Sent
		h.received += e.Received
	}
}

// print writes one row per host, with the homes short in a socket's path.
func (s hostSums) print(out io.Writer, homes event.Homes) {
	names := make([]string, 0, len(s))
	for name := range s {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		h := s[name]
		fmt.Fprintf(out, "%s  allowed %d, denied %d, sent %d bytes, received %d bytes", accesslog.Show(homes.Path(name)), h.allowed, h.denied, h.sent, h.received)
		switch n := len(h.open); n {
		case 0:
		case 1:
			fmt.Fprint(out, "; 1 connection has no closing line, so its bytes are not counted")
		default:
			fmt.Fprintf(out, "; %d connections have no closing line, so their bytes are not counted", n)
		}
		fmt.Fprintln(out)
	}
}
