package generate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

var devDirs = policy.Dirs{Home: "/Users/dev", RealHome: "/Users/dev", Workspace: "/Users/dev/proj", Tmp: "/private/tmp/asbx-1"}

// traceOf writes a trace by hand, one event per line:
//
//	read PATH | xattr PATH | write PATH | unlink PATH | run PATH | host HOST:PORT
//	connect PORT | listen PORT | socket PATH | bind PATH | mach NAME
//
// Paths may start with ~, ${workspace}, ${tmp}, or ${realhome}. After "|"
// follow the process and, if the event was denied, the word "denied".
func traceOf(mode string, d policy.Dirs, lines string) *event.Trace {
	t := &event.Trace{Header: event.Header{
		Mode: mode, Backend: "seatbelt", OS: "macOS 27.2.1", Executable: "/opt/homebrew/bin/agent", Agent: "agent",
		Home: d.Home, RealHome: d.RealHome, Workspace: d.Workspace, Tmp: d.Tmp,
	}}
	path := strings.NewReplacer(workspace, d.Workspace, tmp, d.Tmp, realHome, d.RealHome)
	for line := range strings.SplitSeq(lines, "\n") {
		fields := strings.Split(strings.TrimSpace(line), " | ")
		if fields[0] == "" {
			continue
		}
		op, arg, _ := strings.Cut(fields[0], " ")
		r := event.Record{Verdict: event.Allow, Proc: "node", Count: 1}
		for _, f := range fields[1:] {
			if f == "denied" {
				r.Verdict = event.Deny
			} else {
				r.Proc = f
			}
		}
		if rest, ok := strings.CutPrefix(arg, home); ok {
			arg = d.Home + rest
		}
		arg = path.Replace(arg)
		switch op {
		case "read":
			r.RawOp = "file-read-data"
		case "xattr":
			r.RawOp, arg = "file-read-xattr", "path:"+arg+" xattr:com.apple.provenance"
		case "write":
			r.RawOp = "file-write-create"
		case "unlink":
			r.RawOp = event.OpUnlink
		case "run":
			r.RawOp = "process-exec*"
		case "host":
			r.RawOp, r.Proc = event.OpProxyConnect, "proxy"
		case "connect":
			r.RawOp, arg = "network-outbound", "remote:*:"+arg
		case "listen":
			r.RawOp, arg = "network-bind", "local:*:"+arg
		case "socket":
			r.RawOp = "network-outbound"
		case "bind":
			r.RawOp = "network-bind"
		case "mach":
			r.RawOp = "mach-lookup"
		default:
			panic("unknown operation in test trace: " + line)
		}
		r.Arg = arg
		t.Records = append(t.Records, r)
	}
	return t
}

func observed(lines string) *event.Trace { return traceOf("observe", devDirs, lines) }
func enforced(lines string) *event.Trace { return traceOf("enforce", devDirs, lines) }

func inputs(traces ...*event.Trace) []Input {
	var in []Input
	for i, t := range traces {
		in = append(in, Input{Name: fmt.Sprintf("run%d.jsonl", i+1), Trace: t})
	}
	return in
}

func setting(name string) Options { return Options{Thresholds: Settings[name]} }

// document loads policy text the way the command line does.
func document(t testing.TB, text string) *policy.Document {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Loader{Presets: presets.FS}.Load(path)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	doc.Files = nil
	return doc
}

const basePolicy = "version: 0\nextends: [base]\n"

func draft(t testing.TB, o Options, traces ...*event.Trace) *Draft {
	t.Helper()
	d, err := Generate(document(t, basePolicy), []string{"base"}, inputs(traces...), o)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// rulesOf lists proposals as "read PATTERN", leaving out what was granted to
// the workspace as a whole.
func rulesOf(rules []Proposal) []string {
	short := map[string]string{"filesystem.read": "read ", "filesystem.write": "write ", "network.allow": "net ", "exec.allow": "exec "}
	out := []string{}
	for _, r := range rules {
		out = append(out, short[r.Section]+r.Pattern)
	}
	return out
}

func noteItems(notes []Note, title string) []string {
	for _, n := range notes {
		if strings.HasPrefix(n.Title, title) {
			return n.Items
		}
	}
	return nil
}

func resolved(t testing.TB, text string, trace *event.Trace) *policy.Policy {
	t.Helper()
	p, err := policy.Resolver{Dirs: policy.Dirs{Home: trace.Home, RealHome: trace.RealHome, Workspace: trace.Workspace, Tmp: trace.Tmp}}.Resolve(document(t, text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// refused lists the events that a run was allowed and the policy denies without
// anybody having decided so.
func refused(p *policy.Policy, trace *event.Trace) (out []event.Event, total int) {
	for _, e := range trace.Events() {
		if e.Verdict != event.Allow || e.Kind == event.Platform {
			continue
		}
		total++
		if d := policy.Decide(p, e); !d.Allow && d.Reason != policy.ByDeny && d.Reason != policy.NotNeeded {
			out = append(out, e)
		}
	}
	return out, total
}
