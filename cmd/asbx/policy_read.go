package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

const usageUsage = "policy usage --policy FILE TRACE..."

// policyUsage reports which traces need each allow rule. It never edits.
func policyUsage(args []string) error {
	fs := newFlags(usageUsage)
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
	var needed, matched [][]string
	for _, path := range traces {
		t, err := event.ReadFile(path)
		if err != nil {
			return err
		}
		p, err := resolve(doc, traceDirs(t))
		if err != nil {
			return err
		}
		if rules == nil {
			rules = p.AllowRules()
			needed, matched = make([][]string, len(rules)), make([][]string, len(rules))
		}
		n := policy.NeedOf(p, t.Events())
		for i := range rules {
			if n.Needed[i] {
				needed[i] = append(needed[i], path)
			}
			if n.Matched[i] {
				matched[i] = append(matched[i], path)
			}
		}
	}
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
		return "", len(matched[i]) == 0
	})
	section("Redundant: another rule covers everything they match:", func(i int) (string, bool) {
		return "", len(matched[i]) > 0 && len(needed[i]) == 0
	})
	section("Needed by exactly one trace (candidates for an overlay):", func(i int) (string, bool) {
		if len(needed[i]) != 1 || len(traces) == 1 {
			return "", false
		}
		return needed[i][0], true
	})
	section("Needed:", func(i int) (string, bool) {
		n := len(needed[i])
		return fmt.Sprintf("by %d of %d traces", n, len(traces)), n > 1 || n == 1 && len(traces) == 1
	})
	return nil
}

const explainUsage = "policy explain --policy FILE [--workspace DIR] KIND TARGET"

func policyExplain(args []string) error {
	fs := newFlags(explainUsage)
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
	doc, err := loadDocument(*file)
	if err != nil {
		return err
	}
	dirs, err := currentDirs(*ws)
	if err != nil {
		return err
	}
	p, err := resolve(doc, dirs)
	if err != nil {
		return err
	}
	target := rest[1]
	if strings.HasPrefix(string(kind), "fs.") || kind == event.ProcExec {
		if target == "~" || strings.HasPrefix(target, "~/") {
			target = dirs.Home + target[1:]
		}
		if !strings.HasPrefix(target, "/") {
			return fmt.Errorf("%q is not an absolute path", target)
		}
		target = canon(target)
	} else if sock, ok := strings.CutPrefix(target, "unix:"); ok {
		target = "unix:" + canon(sock)
	} else if kind == event.NetConnect && !strings.Contains(target, ":") {
		target += ":443"
	}
	d := policy.Decide(p, event.Event{Kind: kind, Target: target})
	verdict := "deny"
	if d.Allow {
		verdict = "allow"
	}
	fmt.Printf("%s  %s %s\n", verdict, kind, target)
	switch d.Reason {
	case policy.ByDefault:
		fmt.Println("  no rule covers this, and what no rule covers is denied")
	case policy.ByFloor:
		fmt.Printf("  built-in sensitive list: %s. No policy can allow this.\n", strings.TrimPrefix(d.Rule, "floor "))
	case policy.Uncontrolled:
		fmt.Println("  not controlled by policies")
	case policy.NoVocabulary:
		fmt.Println("  the policy language cannot express this; the backend's fixed baseline decides")
	default:
		fmt.Printf("  %s: %s\n  written at %s\n", d.Reason, d.Rule, d.Origin)
	}
	if d.Note != "" {
		fmt.Println("  " + d.Note)
	}
	if !d.Allow {
		return exitCode(1)
	}
	return nil
}

const showUsage = "policy show --policy FILE [--resolved] [--workspace DIR]"

func policyShow(args []string) error {
	fs := newFlags(showUsage)
	file := fs.String("policy", "", "")
	resolved := fs.Bool("resolved", false, "")
	ws := fs.String("workspace", "", "")
	if _, err := parse(fs, showUsage, args); err != nil {
		return err
	}
	if !*resolved {
		data, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(data)
		return err
	}
	doc, err := loadDocument(*file)
	if err != nil {
		return err
	}
	dirs, err := currentDirs(*ws)
	if err != nil {
		return err
	}
	p, err := resolve(doc, dirs)
	if err != nil {
		return err
	}
	fmt.Printf("~ = %s\n${workspace} = %s\n${tmp} = %s\n", dirs.Home, dirs.Workspace, dirs.Tmp)
	for _, l := range [][]policy.Rule{p.Read, p.Write, p.Deny, p.DenyWrite, p.NetAllow, p.NetDeny, p.ExecAllow, p.ExecDeny, p.MachLookup, p.Protected} {
		if len(l) == 0 {
			continue
		}
		fmt.Printf("\n%s\n", l[0].Section)
		for _, r := range l {
			real := ""
			if s := r.Path.String(); s != "" && s != r.Text {
				real = "= " + s
			}
			fmt.Printf("  %-44s %-24s %s\n", r.Text, r.Origin, real)
		}
	}
	fmt.Printf("\nexec.default %s\nenv.pass %s\n", map[bool]string{true: "allow", false: "deny"}[p.ExecDefaultAllow], strings.Join(p.EnvPass, " "))
	for _, v := range p.EnvSet {
		fmt.Printf("env.set %s=%s\n", v.Name, v.Value)
	}
	fmt.Printf("\nplus the built-in sensitive list, %d patterns that no rule can override\n", len(p.Floor))
	return nil
}

const describeUsage = "policy describe --policy FILE"

func policyDescribe(args []string) error {
	fs := newFlags(describeUsage)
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
	return nil
}
