package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/backend"
	"github.com/pogao/agent-sandbox/internal/backend/seatbelt"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/generate"
	"github.com/pogao/agent-sandbox/internal/netproxy"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

const runUsage = "run --policy FILE [--overlay FILE]... [--workspace DIR] [--out DIR] [--report-allows] [observe's other flags] -- COMMAND"

func run(args []string) error {
	var s session
	var overlays list
	fs := newFlags(runUsage)
	s.register(fs)
	file := fs.String("policy", "", "")
	fs.Var(&overlays, "overlay", "")
	reportAllows := fs.Bool("report-allows", false, "")
	argv, err := parse(fs, runUsage, args)
	if err != nil {
		return err
	}
	if len(s.allowWrite) > 0 {
		return errors.New("--allow-write belongs to observe; with run, the policy decides what may be written")
	}
	doc, err := loadDocument(*file, overlays...)
	if err != nil {
		return err
	}
	if err := s.prepare(argv); err != nil {
		return err
	}
	defer s.cleanup()

	home := ""
	if doc.HomeMode.Value == "throwaway" {
		if home, err = os.MkdirTemp("/tmp", "asbx-home-"); err != nil {
			return err
		}
		defer os.RemoveAll(home)
		s.dirs.Home = canon(home)
	}
	p, err := resolve(doc, s.dirs)
	if err != nil {
		return err
	}
	env := policyEnv(p, parentEnv())
	if home != "" {
		if err := fillHome(p, s.dirs.Home, s.dirs.RealHome); err != nil {
			return err
		}
		pointAtHome(env, s.dirs.Home)
	}

	s.withheld = withheld(env)

	allow := func(target string) bool {
		return policy.Decide(p, event.ProxyEvent(target, s.busy)).Allow
	}
	// A private address passes only when a rule names it; a public name that
	// resolves to one does not.
	literal := func(target string) bool {
		host := event.ProxyEvent(target, s.busy)
		return isLocalTarget(target) && policy.Decide(p, host).Allow
	}
	t, proxy, err := s.execute(backend.Enforce, p, env, netproxy.Config{Allow: allow, AllowLiteral: literal}, nil, *reportAllows, hashFiles(doc.Files))
	if err != nil {
		return err
	}
	reportPaid(proxy)
	fmt.Fprint(os.Stderr, denialReport(p, t, s.tracePath(), *file, overlays, generate.Avoidable(doc, t), presetHint(p, t)))
	if t.ExitCode != 0 {
		if len(s.withheld) > 0 {
			fmt.Fprintf(os.Stderr, "asbx: the command failed. %d environment variables were kept from it; asbx trace summary %s names them\n", len(s.withheld), s.tracePath())
		}
		return exitCode(t.ExitCode)
	}
	return nil
}

// withheld names the variables of this process that the command did not get.
// A program without one usually does something else instead of failing, so
// nothing but this points at the policy.
func withheld(env map[string]string) []string {
	var names []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if _, ok := env[name]; !ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// policyEnv keeps the variables the policy names. Without a rule nothing gets
// through.
func policyEnv(p *policy.Policy, parent map[string]string) map[string]string {
	env := map[string]string{}
	for name, value := range parent {
		if matchesName(p.EnvPass, name) {
			env[name] = value
		}
	}
	for _, v := range p.EnvSet {
		env[v.Name] = v.Value
	}
	return env
}

// pointAtHome sends everything that has a conventional place in the home to
// the throwaway one.
func pointAtHome(env map[string]string, home string) {
	env["HOME"] = home
	env["XDG_CONFIG_HOME"] = home + "/.config"
	env["XDG_DATA_HOME"] = home + "/.local/share"
	env["XDG_STATE_HOME"] = home + "/.local/state"
	env["XDG_CACHE_HOME"] = home + "/.cache"
}

// fillHome copies the copy_in entries. An entry on the sensitive list is
// refused: the floor must not leak through a copy.
func fillHome(p *policy.Policy, home, realHome string) error {
	for _, src := range p.CopyIn {
		if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		rel, err := filepath.Rel(realHome, src)
		if err != nil {
			return err
		}
		err = filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if f, ok := policy.OnFloor(p.Floor, canon(path), false); ok {
				return fmt.Errorf("home.copy_in: %s is on the built-in sensitive list (%s)", path, f.Text)
			}
			sub, err := filepath.Rel(src, path)
			if err != nil {
				return err
			}
			dst := filepath.Join(home, rel, sub)
			if d.IsDir() {
				return os.MkdirAll(dst, 0o700)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return err
			}
			return os.WriteFile(dst, data, 0o600)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func hashFiles(files []string) string {
	h := sha256.New()
	for _, f := range files {
		data, _ := os.ReadFile(f)
		fmt.Fprintf(h, "%d\n%s", len(data), data)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// denialReport is the main feedback while writing a policy. It separates what
// somebody decided from what nobody has decided yet.
func denialReport(p *policy.Policy, t *event.Trace, trace, file string, overlays []string, avoidable []generate.Proposal, hint string) string {
	type group struct {
		title string
		lines []string
	}
	undecided := &group{title: "not covered by any rule (nobody has decided yet)"}
	ruled := &group{title: "denied by a rule (already decided)"}
	floor := &group{title: "on the built-in sensitive list (no policy can allow it)"}
	hidden := &group{title: "hidden by --anonymous, whatever the policy says"}
	odd := &group{title: "blocked although the policy allows it (please report this)"}
	platform, settled := 0, 0
	search := generate.SearchOf(t)
	var searched []string // what a search of the disk was refused
	for _, e := range t.Events() {
		if e.Verdict != event.Deny {
			continue
		}
		d := policy.Decide(p, e)
		line := fmt.Sprintf("%-11s %s", e.Kind, tilde(p.Dirs, e.Target))
		if e.Proc != "" && e.Proc != "proxy" {
			line += "  (" + e.Proc + ")"
		}
		line = event.OneLine(line)
		switch {
		case d.Reason == policy.NoVocabulary:
			platform++
		case e.RawOp == event.OpProxyPaid:
			floor.lines = append(floor.lines, line+"  a paid model provider")
		case t.Anonymous && e.Kind == event.FSRead && seatbelt.Telltale(e.Target):
			hidden.lines = append(hidden.lines, line)
		case d.Allow:
			odd.lines = append(odd.lines, line)
		case d.Reason == policy.ByFloor:
			floor.lines = append(floor.lines, line)
		case d.Reason == policy.ByDeny && strings.HasPrefix(d.Origin.File, "preset:"):
			settled++
		case d.Reason == policy.ByDeny:
			ruled.lines = append(ruled.lines, line+"  by "+d.Rule+" at "+d.Origin.String())
		case search.Only(e):
			searched = append(searched, e.Target)
		default:
			if d.Note != "" {
				line += "  " + d.Note
			}
			undecided.lines = append(undecided.lines, line)
		}
	}
	all := "asbx policy check --policy " + file + " " + trace
	var b strings.Builder
	if t.Incomplete != "" {
		fmt.Fprintf(&b, "asbx: the record of this run may be incomplete: %s\n", t.Incomplete)
	}
	for _, g := range []*group{undecided, odd, ruled, floor, hidden} {
		if len(g.lines) == 0 {
			continue
		}
		slices.Sort(g.lines)
		fmt.Fprintf(&b, "asbx: %d %s:\n", len(g.lines), g.title)
		const most = 20
		for i, l := range g.lines {
			if i == most {
				fmt.Fprintf(&b, "  and %d more; %s lists all\n", len(g.lines)-most, all)
				break
			}
			fmt.Fprintln(&b, "  "+l)
		}
	}
	if len(searched) > 0 {
		const most = 8
		areas := generate.Areas(t, searched)
		more := ""
		if len(areas) > most {
			more = fmt.Sprintf(", and %d more", len(areas)-most)
		}
		b.WriteString(event.OneLine(fmt.Sprintf("asbx: %s searched the disk and was refused in %d places: %s%s", strings.Join(search.Programs, " and "), len(areas), strings.Join(areas[:min(most, len(areas))], ", "), more)))
		b.WriteString("\n  A search skips what it may not see. If the work needed one of them, add that one under filesystem.read.\n")
	}
	if settled > 0 {
		fmt.Fprintf(&b, "asbx: %d denied by a preset, which programs are known to do without; %s names them\n", settled, all)
	}
	if platform > 0 {
		fmt.Fprintf(&b, "asbx: %d system operations outside the policy language were denied too; most programs do without them\n", platform)
	}
	for _, a := range avoidable {
		name, value, _ := strings.Cut(a.Pattern, "=")
		fmt.Fprintf(&b, "asbx: one of them has a known cure that grants nothing. Under env.set, write %s: %s\n  This %s.\n", name, value, a.Why)
	}
	if len(undecided.lines) > 0 {
		if hint != "" {
			hint = "asbx: " + hint + "\n"
		}
		cmd := "asbx policy suggest --policy " + file
		for _, o := range overlays {
			cmd += " --overlay " + o
		}
		if t.ExitCode == 0 {
			// Half of what a hasty author accepts was never needed (docs/FINDINGS.md, Q7).
			b.WriteString("asbx: if the work got done, nothing needed the undecided ones. Leave them denied, or put them under deny to record that decision.\n")
			fmt.Fprintf(&b, "%sasbx: if it did not, see what rules would allow them:\n  %s %s\n", hint, cmd, trace)
		} else {
			b.WriteString(hint)
			fmt.Fprintf(&b, "asbx: to see what rules would allow the undecided ones:\n  %s %s\n", cmd, trace)
		}
	} else if t.ExitCode == 0 && len(avoidable) == 0 {
		// An agent ends well even when a tool it ran did not.
		left := "nothing is left to decide"
		if len(searched) > 0 {
			left = "apart from the search, nothing is left to decide"
		}
		b.WriteString("asbx: " + left + ". If the work did not get done, record the command once with asbx observe.\n")
	} else if len(avoidable) == 0 {
		why := "nothing here explains why the command failed"
		if len(ruled.lines)+len(floor.lines)+len(odd.lines)+len(hidden.lines)+len(searched) > 0 {
			why = "if the denials above do not explain why the command failed, nothing here does"
		}
		// access(2) is refused without a report.
		fmt.Fprintf(&b, "asbx: %s. A program that checks a file before it opens it leaves no trace of the refusal.\n"+
			"asbx: record the command once with asbx observe, and give that trace to asbx policy suggest --policy %s\n", why, file)
	}
	return b.String()
}

// judged puts a run together with the presets that may fit it.
func judged(p *policy.Policy, t *event.Trace) generate.Judged {
	l := policy.Loader{Presets: presets.FS}
	program := cmp.Or(t.Agent, path.Base(t.Executable))
	known := map[string]*policy.Policy{}
	for _, name := range l.PresetNames() {
		if agent, ok := strings.CutPrefix(name, "agent/"); ok && agent != program {
			continue // another agent's preset may cover the same path by chance
		}
		names := []string{"base"} // no other preset is complete without it
		if name != "base" {
			names = append(names, name)
		}
		doc, err := l.LoadPresets(names...)
		if err != nil {
			continue
		}
		if r, err := resolve(doc, p.Dirs); err == nil {
			known[name] = r
		}
	}
	return generate.Judged{Trace: t, Policy: p, Presets: known}
}

func presetHint(p *policy.Policy, t *event.Trace) string {
	fits, undecided := generate.Fits([]generate.Judged{judged(p, t)}, t.Mode == "enforce")
	if len(fits) == 0 {
		return ""
	}
	var names []string
	answers := 0
	for _, f := range fits {
		names = append(names, f.Preset)
		answers += f.Answers
	}
	return fmt.Sprintf("presets answer %d of the %d undecided ones, and what the next run would ask. Under extends, add: %s", answers, undecided, strings.Join(names, ", "))
}

// tilde writes a path the way a policy would.
func tilde(d policy.Dirs, target string) string {
	for _, v := range []struct{ dir, name string }{{d.Workspace, "${workspace}"}, {d.Tmp, "${tmp}"}, {d.Home, "~"}, {d.RealHome, "${realhome}"}} {
		if v.dir == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(target, v.dir); ok && (rest == "" || rest[0] == '/') {
			return v.name + rest
		}
	}
	return target
}
