package event

import (
	"cmp"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
)

// maxGroups bounds each list in a summary.
const maxGroups = 25

// Summary describes a trace in a page or so of text, for a person or a model.
func Summary(t *Trace) string {
	var b strings.Builder
	p := func(format string, args ...any) { b.WriteString(OneLine(fmt.Sprintf(format, args...)) + "\n") }
	events := t.Events()

	p("%s run of %s, exit code %d, %s", t.Mode, cmp.Or(t.Agent, t.Short(t.Executable)), t.ExitCode, t.End.Sub(t.Start).Round(time.Millisecond))
	if t.Driver != "" {
		p("driven by %s", t.Driver)
	}
	if t.Incomplete != "" {
		p("INCOMPLETE: %s", t.Incomplete)
	}
	// The account's home is not written out: it holds the account's name.
	homes := Homes{Home: t.Home, RealHome: t.RealHome}
	home := "~"
	if t.Home == "" {
		home = ""
	} else if t.RealHome != "" && !strings.EqualFold(t.RealHome, t.Home) {
		home = Homes{RealHome: t.RealHome}.Path(t.Home)
	}
	p("~ = %s, ${workspace} = %s, ${tmp} = %s", home, homes.Path(t.Workspace), homes.Path(t.Tmp))
	if len(t.EnvWithheld) > 0 {
		p("variables kept from the command: %s", strings.Join(t.EnvWithheld, ", "))
	}

	counts := map[Kind][2]int{}
	for _, e := range events {
		c := counts[e.Kind]
		if e.Verdict == Deny {
			c[1]++
		} else {
			c[0]++
		}
		counts[e.Kind] = c
	}
	b.WriteString("\n")
	p("distinct events (allowed / denied):")
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		p("  %-12s %6d / %d", k, counts[k][0], counts[k][1])
	}

	var denied []string
	for _, e := range events {
		if e.Verdict == Deny && e.Kind != Platform {
			denied = append(denied, fmt.Sprintf("%-11s %s  (%s)", e.Kind, t.Short(e.Target), e.Proc))
		}
	}
	section(p, "denied", denied)

	var hosts, execs []string
	reads, writes := map[string]int{}, map[string]int{}
	ops := map[string]int{}
	for _, e := range events {
		if e.Kind == Platform {
			ops[e.RawOp+" "+string(e.Verdict)]++
			continue
		}
		if e.Verdict == Deny {
			continue
		}
		switch e.Kind {
		case NetConnect, NetListen:
			target := e.Target
			if sock, ok := strings.CutPrefix(target, "unix:"); ok {
				target = "unix:" + t.Short(sock)
			}
			hosts = append(hosts, fmt.Sprintf("%-11s %s", e.Kind, target))
		case ProcExec:
			execs = append(execs, t.Short(e.Target))
		case FSRead:
			reads[t.group(e.Target)]++
		case FSWrite:
			writes[t.group(e.Target)]++
		}
	}
	section(p, "network", hosts)
	section(p, "programs run", execs)
	section(p, "written, by directory (distinct paths)", ranked(writes))
	section(p, "read, by directory (distinct paths)", ranked(reads))
	section(p, "platform operations (distinct arguments)", ranked(ops))
	return b.String()
}

func section(p func(string, ...any), title string, lines []string) {
	if len(lines) == 0 {
		return
	}
	p("")
	p("%s:", title)
	for _, l := range lines[:min(len(lines), maxGroups)] {
		p("  %s", l)
	}
	if n := len(lines) - maxGroups; n > 0 {
		p("  ... and %d more", n)
	}
}

func ranked(m map[string]int) []string {
	keys := slices.SortedFunc(maps.Keys(m), func(a, b string) int {
		return cmp.Or(cmp.Compare(m[b], m[a]), cmp.Compare(a, b))
	})
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = fmt.Sprintf("%6d  %s", m[k], k)
	}
	return out
}

// Short writes a path with the policy variables.
func (t *Trace) Short(target string) string {
	for _, v := range []struct{ dir, name string }{{t.Workspace, "${workspace}"}, {t.Tmp, "${tmp}"}, {t.Home, "~"}, {t.RealHome, "${realhome}"}} {
		if v.dir != "" && (target == v.dir || strings.HasPrefix(target, v.dir+"/")) {
			return v.name + target[len(v.dir):]
		}
	}
	return target
}

// group names the directory a path is counted under: at most three levels.
func (t *Trace) group(target string) string {
	dir := path.Dir(t.Short(target))
	parts := strings.Split(dir, "/")
	depth := 4
	if !strings.HasPrefix(dir, "/") {
		depth = 3
	}
	if len(parts) > depth {
		return strings.Join(parts[:depth], "/") + "/..."
	}
	return dir
}

// OneLine keeps text from a trace, such as a file name, inside its line, and
// away from the terminal. An observed program chooses that text.
func OneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || r == '\uFEFF' {
			return '?'
		}
		return r
	}, s)
}
