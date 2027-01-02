package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/lint"
	"github.com/pogao/agent-sandbox/internal/policy"
)

const usageUsage = "policy usage --policy FILE TRACE..."

// policyUsage reports which traces need each allow rule. It never edits.
func policyUsage(args []string) error {
	fs := newFlags()
	file := fs.String("policy", "", "")
	traces, err := parse(fs, usageUsage, args)
	if err != nil {
		return err
	}
	if len(traces) == 0 {
		return usageError(usageUsage)
	}
	doc, err := loadDocument(*file)
	if err != nil {
		return err
	}
	var rules []policy.Rule
	var all *policy.Use
	var needed [][]string
	for _, path := range traces {
		t, err := event.ReadFile(path)
		if err != nil {
			return err
		}
		p, err := resolve(doc, policy.DirsOf(t))
		if err != nil {
			return err
		}
		if rules == nil {
			rules = p.AllowRules()
			all, needed = policy.NewUse(len(rules)), make([][]string, len(rules))
		}
		one := policy.NewUse(len(rules))
		one.Add(p, t.Events())
		all.Add(p, t.Events())
		for i, yes := range one.Needed() {
			if yes {
				needed[i] = append(needed[i], path)
			}
		}
	}
	matched := all.Matched()
	own := func(i int) bool { return !strings.HasPrefix(rules[i].Origin.File, "preset:") }
	// A package proxy's allow is not a rule to remove by itself: the option
	// that makes it also closes the public registries.
	removable := func(i int) bool { return own(i) && !rules[i].ConnectOnly() }
	spare := all.Spare(removable)
	section := func(title string, pick func(i int) (string, bool)) {
		first := true
		for i, r := range rules {
			if note, ok := pick(i); ok {
				if first {
					fmt.Println(title)
					first = false
				}
				fmt.Printf("  %-52s %s  %s\n", r, r.Origin, note)
			}
		}
	}
	section("Not used by any trace (candidates for removal):", func(i int) (string, bool) {
		return "", removable(i) && !matched[i]
	})
	section("Can go, all of them together: other rules cover what they were used for:", func(i int) (string, bool) {
		return "", spare[i]
	})
	section("Needed by exactly one trace (candidates for an overlay):", func(i int) (string, bool) {
		if !own(i) || spare[i] || len(needed[i]) != 1 || len(traces) == 1 {
			return "", false
		}
		return needed[i][0], true
	})
	section("Needed:", func(i int) (string, bool) {
		n := len(needed[i])
		note := fmt.Sprintf("by %d of %d traces", n, len(traces))
		if n == 0 {
			note = "unless another rule for the same thing stays"
		}
		return note, own(i) && matched[i] && !spare[i] && (n != 1 || len(traces) == 1)
	})
	used, preset := 0, 0
	for i := range rules {
		if !own(i) {
			preset++
			if matched[i] {
				used++
			}
		}
	}
	fmt.Printf("Presets: the traces use %d of their %d rules.\n", used, preset)
	return nil
}

const explainUsage = "policy explain --policy FILE [--workspace DIR] KIND TARGET"

func policyExplain(args []string) error {
	fs := newFlags()
	file := fs.String("policy", "", "")
	ws := fs.String("workspace", "", "")
	rest, err := parse(fs, explainUsage, args)
	if err != nil {
		return err
	}
	if len(rest) != 2 {
		return usageError(explainUsage)
	}
	kind := event.Kind(rest[0])
	switch kind {
	case event.FSRead, event.FSWrite, event.FSMeta, event.NetConnect, event.NetListen, event.ProcExec, event.Platform:
	default:
		return fmt.Errorf("unknown kind %q; use fs.read, fs.write, fs.meta, net.connect, net.listen, proc.exec, or platform", rest[0])
	}
	p, err := loadPolicy(*file, *ws)
	if err != nil {
		return err
	}
	target := rest[1]
	if strings.HasPrefix(string(kind), "fs.") || kind == event.ProcExec {
		target = expandHome(p.Dirs, target)
		if !strings.HasPrefix(target, "/") {
			return fmt.Errorf("%q is not an absolute path", target)
		}
		target = canon(target)
	} else if sock, ok := strings.CutPrefix(target, "unix:"); ok {
		target = "unix:" + canon(expandHome(p.Dirs, sock))
	} else if kind == event.NetConnect && !strings.Contains(target, ":") {
		target += ":443"
	}
	d := policy.Decide(p, event.Event{Kind: kind, Target: target})
	verdict := "deny"
	if d.Allow {
		verdict = "allow"
	}
	// The answer is written with the homes short, as asbx log writes them.
	homes := event.Homes{Home: p.Dirs.Home, RealHome: p.Dirs.RealHome}
	shown := homes.Path(target)
	if kind == event.Platform {
		shown = homes.Text(target)
	}
	fmt.Printf("%s  %s %s\n", verdict, kind, shown)
	var b strings.Builder
	switch d.Reason {
	case policy.NotNeeded:
		fmt.Fprintf(&b, "  %s says that programs do without this, and nothing allows it\n  written at %s\n", d.Rule, d.Origin)
	case policy.ByDefault:
		fmt.Fprintln(&b, "  no rule covers this, and what no rule covers is denied")
	case policy.ByFloor:
		fmt.Fprintf(&b, "  built-in sensitive list: %s. No policy can allow this.\n", strings.TrimPrefix(d.Rule, "floor "))
	case policy.ByGuard:
		fmt.Fprintf(&b, "  built-in guarded list: %s. Only a rule that names this place allows it.\n", strings.TrimPrefix(d.Rule, "guarded "))
	case policy.Uncontrolled:
		fmt.Fprintln(&b, "  not controlled by policies")
	case policy.NoVocabulary:
		fmt.Fprintln(&b, "  the policy language cannot express this; the backend's fixed baseline decides")
	default:
		fmt.Fprintf(&b, "  %s: %s\n  written at %s\n", d.Reason, d.Rule, d.Origin)
	}
	if d.Note != "" {
		fmt.Fprintln(&b, "  "+d.Note)
	}
	fmt.Print(homes.Text(b.String()))
	if !d.Allow {
		return exitCode(1)
	}
	return nil
}

// expandHome reads ~ and ${realhome} at the start of a path, as policies and
// asbx log write them.
func expandHome(d policy.Dirs, path string) string {
	for _, v := range []struct{ name, dir string }{{"~", d.Home}, {"${realhome}", d.RealHome}} {
		if rest, ok := strings.CutPrefix(path, v.name); ok && (rest == "" || rest[0] == '/') {
			return v.dir + rest
		}
	}
	return path
}

const showUsage = "policy show --policy FILE [--resolved] [--workspace DIR]"

func policyShow(args []string) error {
	fs := newFlags()
	file := fs.String("policy", "", "")
	resolved := fs.Bool("resolved", false, "")
	ws := fs.String("workspace", "", "")
	if _, err := parse(fs, showUsage, args); err != nil {
		return err
	}
	if *file == "" {
		return errRequired
	}
	if !*resolved {
		data, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(data)
		return err
	}
	p, err := loadPolicy(*file, *ws)
	if err != nil {
		return err
	}
	fmt.Printf("~ = %s\n${workspace} = %s\n${tmp} = %s\n${state} = %s\n", p.Dirs.Home, p.Dirs.Workspace, p.Dirs.Tmp, p.Dirs.State())
	section := ""
	for _, r := range append(p.Rules(), p.Protected...) {
		if r.Section != section {
			section = r.Section
			fmt.Printf("\n%s\n", section)
		}
		real := ""
		if s := r.Path.String(); s != "" && s != r.Text {
			real = "= " + s
		}
		fmt.Printf("  %-44s %-24s %s\n", r.Text, r.Origin, real)
	}
	fmt.Printf("\nexec.default %s\nenv.pass %s\n", map[bool]string{true: "allow", false: "deny"}[p.ExecDefaultAllow], strings.Join(p.EnvPass, " "))
	for _, v := range p.EnvSet {
		fmt.Printf("env.set %s=%s\n", v.Name, v.Value)
	}
	if k := p.Packages; k != nil {
		fmt.Println("\ndependencies only through the package proxy; the public registries under packages are denied on every port")
		for _, eco := range policy.Ecosystems {
			u := k.URLs[eco.Name]
			if u.Value == "" {
				fmt.Printf("  %-9s no URL, so nothing can be downloaded\n", eco.Name)
				continue
			}
			fmt.Printf("  %-9s %-44s %s\n", eco.Name, u.Value, u.Origin)
		}
	}
	fmt.Printf("\nplus the built-in sensitive list, %d patterns that no rule can override\n", len(p.Floor))
	fmt.Printf("and the built-in guarded list, %d patterns that only a rule that names them opens\n", len(p.Guarded)-len(p.GuardWrite))
	return nil
}

const describeUsage = "policy describe --policy FILE"

func policyDescribe(args []string) error {
	fs := newFlags()
	file := fs.String("policy", "", "")
	if _, err := parse(fs, describeUsage, args); err != nil {
		return err
	}
	doc, err := loadDocument(*file)
	if err != nil {
		return err
	}
	// Descriptions keep the variables, so any workspace will do.
	p, err := policy.Resolver{Dirs: policy.Dirs{Home: "/home", RealHome: "/home", Workspace: "/workspace", Tmp: "/tmp"}}.Resolve(doc)
	if err != nil {
		return err
	}
	fmt.Print(policy.Describe(p))
	fmt.Fprint(os.Stderr, exposureText(lint.Exposes(p, doc)))
	return nil
}

// exposureText is the part of describe for the owner, on standard error, so
// that what goes into an agent's instructions leaves it out.
func exposureText(x lint.Exposure) string {
	list := func(items []string, none string) string {
		if len(items) == 0 {
			return none
		}
		return strings.Join(items, "; ")
	}
	var b strings.Builder
	b.WriteString("\nasbx: for you, not for the agent (on standard error):\n")
	fmt.Fprintf(&b, "  What of value the run can read: %s\n", list(x.Values, "nothing that lint knows to be of value"))
	fmt.Fprintf(&b, "  Where data can go: %s\n", list(x.Hosts, "no host"))
	fmt.Fprintf(&b, "  Files that run later that the run can change, beyond the workspace's own code: %s\n", list(x.Later, "none"))
	if len(x.Values) > 0 && len(x.Sinks) > 0 {
		b.WriteString("  Both the first and a host where anyone can receive data: see the exposure finding of asbx policy lint.\n")
	}
	return b.String()
}
