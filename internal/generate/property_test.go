package generate

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// randomTrace mixes places, names, and operations without any plan, including
// names that are hard to write in a pattern or in YAML.
func randomTrace(r *rand.Rand, n int) *event.Trace {
	d := devDirs
	switch r.IntN(4) {
	case 0:
		cell := fmt.Sprintf("/private/tmp/cell-%d", 100000+r.IntN(900000))
		d = policy.Dirs{Home: cell + "/home", RealHome: "/Users/dev", Workspace: cell + "/ws", Tmp: cell + "/tmp"}
	case 1:
		d.Workspace = "/Users/dev/repos/some proj"
	case 2:
		d.Workspace = "/Volumes/work/p*q"
	}
	roots := []string{d.Home, d.RealHome, d.Workspace, d.Tmp, "", "/Users", "/opt/homebrew", "/Library", "/Applications", "/private/var/folders/x7/abc0000gn", "/private/tmp",
		d.Home + "/.config", d.Home + "/.cache", d.Home + "/.local/share", d.Home + "/Library/Caches", d.Home + "/Library/Application Support", d.Home + "/Library"}
	hex := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteByte("0123456789abcdef"[r.IntN(16)])
		}
		return b.String()
	}
	name := func() string {
		fixed := []string{"a", "B", "bin", "lib", "tool", "config.json", "data.db", "data.db-wal", "tmp", "x y", "#x", "x #y", "a: b", "'q'", `"q"`, `back\slash`, "é", "ÉCOLE", "a*b", "**",
			"${HOME}", "~", "~x", "-", "- x", "null", "tab\there", "line\nbreak", "bad\xffutf8", "...", "[x]", "{y}", "%z", "@w", "!v", "&u", "*", "fish", "Google", "gcloud", ".docker", ".zshrc.lock", "\u2028", "Icon\r"}
		switch r.IntN(6) {
		case 0:
			return hex(40)
		case 1:
			return fmt.Sprintf("%s-%s.json", fixed[r.IntN(5)], hex(8))
		case 2:
			return "file" + fmt.Sprint(r.IntN(30))
		case 3:
			return "config.json.tmp." + fmt.Sprint(r.IntN(99999))
		case 4:
			return hex(2)
		}
		return fixed[r.IntN(len(fixed))]
	}
	t := traceOf("observe", d, "")
	for range n {
		rec := event.Record{Verdict: event.Allow, Proc: []string{"node", "git", "x\ny # z"}[r.IntN(3)], Count: 1 + r.IntN(5)}
		if r.IntN(10) == 0 {
			rec.Verdict = event.Deny
		}
		path := roots[r.IntN(len(roots))]
		for range r.IntN(5) {
			path += "/" + name()
		}
		if path == "" {
			path = "/"
		}
		switch r.IntN(12) {
		case 0:
			rec.RawOp, rec.Arg = event.OpProxyConnect, fmt.Sprintf("h%d.%s.example.com:%d", r.IntN(8), hex(1), []int{443, 443, 80}[r.IntN(3)])
		case 1:
			rec.RawOp, rec.Arg = "network-outbound", fmt.Sprintf("remote:*:%d", 8000+r.IntN(4))
		case 2:
			rec.RawOp, rec.Arg = "network-bind", "local:*:0"
		case 3:
			rec.RawOp, rec.Arg = "network-bind", path
		case 4, 5, 6, 7:
			rec.RawOp, rec.Arg = "file-write-create", path
		default:
			rec.RawOp, rec.Arg = "file-read-data", path
		}
		t.Records = append(t.Records, rec)
	}
	return t
}

// Whatever the traces hold: the draft loads with the strict loader, allows
// every file, program, and named host the runs were allowed, stays away from
// the sensitive list, and does not depend on the order of the traces.
func TestRandomTraces(t *testing.T) {
	seeds := 100
	if n, err := strconv.Atoi(os.Getenv("ASBX_SEEDS")); err == nil {
		seeds = n
	}
	for seed := range seeds {
		r := rand.New(rand.NewPCG(uint64(seed), 1))
		var traces []*event.Trace
		for range 1 + r.IntN(3) {
			traces = append(traces, randomTrace(r, 1+r.IntN(120)))
		}
		o := setting([]string{"tight", "default", "loose"}[r.IntN(3)])
		d := draft(t, o, traces...)
		text := d.YAML()
		for i, trace := range traces {
			p := resolved(t, text, trace)
			denied, _ := refused(p, trace)
			for _, e := range denied {
				if strings.ContainsAny(e.Target, "*$\t\n\r\xff\ufffd") && len(noteItems(d.Notes, "Events no rule can cover")) > 0 {
					continue // the "*" that stands for these would reach the sensitive list
				}
				if why := policy.Decide(p, e); why.Reason != policy.ByFloor && !strings.HasPrefix(why.Rule, "floor ") && why.Note == "" {
					t.Errorf("seed %d: trace %d was allowed %s %q, the draft denies it: %+v\n%s", seed, i, e.Kind, e.Target, why, text)
				}
			}
			for _, rule := range slices.Concat(p.Read, p.Write) {
				if rule.Origin.File == "preset:base" {
					continue
				}
				if f, bad := aimedAtFloor(p.Floor, rule); bad {
					t.Errorf("seed %d: %s covers the sensitive path %s", seed, rule, f)
				}
				for _, c := range []string{"/Users", "/Users/dev", trace.Home, trace.Home + "/Library", trace.Home + "/.cache", trace.Home + "/Library/Caches", "/Volumes", "/private/tmp", "/opt"} {
					if below, _ := glob.Under(c, "/**"); rule.Path.Covers(below) && !within(trace.Workspace, c, rule) {
						t.Errorf("seed %d: %s is above the ceiling %s", seed, rule, c)
					}
				}
			}
		}
		shuffled := slices.Clone(traces)
		r.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		for _, trace := range shuffled {
			records := slices.Clone(trace.Records)
			r.Shuffle(len(records), func(i, j int) { records[i], records[j] = records[j], records[i] })
			copied := *trace
			copied.Records = records
			*trace = copied
		}
		if again := draft(t, o, shuffled...).YAML(); again != text {
			t.Errorf("seed %d: another order gives another draft:\n%s\n---\n%s", seed, text, again)
		}
		if t.Failed() {
			return
		}
	}
}

// within reports a rule for the workspace itself, which may lie anywhere.
func within(ws, dir string, rule policy.Rule) bool {
	return strings.HasPrefix(rule.Text, workspace) && strings.HasPrefix(ws, dir)
}

// aimedAtFloor is written apart from clearOfFloor, so that one checks the
// other: it tries the paths on the list instead of comparing patterns.
func aimedAtFloor(floor []policy.FloorRule, rule policy.Rule) (string, bool) {
	for _, f := range floor {
		if f.WriteOnly && rule.Section != "filesystem.write" || strings.HasPrefix(f.Text, "/**/") {
			continue
		}
		path := strings.NewReplacer("/**", "/x/y", "*", "z").Replace(f.Path.String())
		if rule.Path.Match(path) || rule.Path.Match(f.Path.Dir()) && f.Path.Match(f.Path.Dir()) {
			return f.Text, true
		}
	}
	return "", false
}

// The budget is 10 s for 100,000 distinct events. A thousand of them lie
// directly in directories that are never granted whole, so each needs a rule.
func TestFastEnough(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 7))
	trace := observed("")
	for i := range 1000 {
		trace.Records = append(trace.Records, observed("read ~/Library/Preferences/com.example.app"+strings.Repeat("x", i%40)+string(rune('a'+i%26))+".plist").Records...)
	}
	for i := range 99_000 {
		dir := []string{"~/Library/Caches/go-build", "~/go/pkg/mod/github.com", "~/.config", "${workspace}/src", "/opt/homebrew/Cellar", "~"}[i%6]
		op := []string{"read ", "write "}[r.IntN(2)]
		line := fmt.Sprintf("%s%s/pkg%d/v%d/file-%08x.go | proc%d", op, dir, i%700, i%13, r.Uint32(), i%9)
		trace.Records = append(trace.Records, observed(line).Records...)
	}
	if n := len(trace.Events()); n < 99_000 {
		t.Fatalf("only %d distinct events", n)
	}
	for name, work := range map[string]func() int{
		"generate": func() int { return len(draft(t, setting("default"), trace).Rules) },
		"suggest":  func() int { return len(suggest(t, basePolicy, setting("default"), trace).Suggestions) },
	} {
		start := time.Now()
		rules := work()
		took := time.Since(start)
		t.Logf("%s: %d rules in %v", name, rules, took)
		if took > 10*time.Second {
			t.Errorf("%s took %v, want under 10s", name, took)
		}
	}
}
