package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/pogao/agent-sandbox/internal/lint"
	"github.com/pogao/agent-sandbox/internal/policy"
)

const lintUsage = "policy lint [--overlay FILE]... [--json] [--workspace DIR] FILE"

// policyLint reports grants worth a second look. It exits 1 on an error-level
// finding; warnings alone do not fail.
func policyLint(args []string) error {
	fs := newFlags(lintUsage)
	var overlays list
	fs.Var(&overlays, "overlay", "")
	asJSON := fs.Bool("json", false, "")
	ws := fs.String("workspace", "", "")
	files, err := parse(fs, lintUsage, args)
	if err != nil {
		return err
	}
	if len(files) != 1 {
		return usageError(lintUsage)
	}
	doc, err := loadDocument(files[0], overlays...)
	if err != nil {
		return err
	}
	dirs, err := dryRunDirs(doc, *ws)
	if err != nil {
		return err
	}
	p, err := resolve(doc, dirs)
	if err != nil {
		return err
	}
	findings := lint.Lint(p, doc)
	sum := lint.Summarize(doc, findings)
	if *asJSON {
		err = printJSON(struct {
			Policy string `json:"policy"`
			lint.Summary
			Findings []findingJSON `json:"findings"`
		}{files[0], sum, findingsJSON(findings)})
		if err != nil {
			return err
		}
	} else {
		for _, f := range findings {
			fmt.Printf("%-7s  %s  %s  [%s]\n    %s\n", f.Severity, f.Origin, f.Rule, f.Check, f.Message)
		}
		fmt.Printf("%s: %d errors, %d warnings, %d notes; %d rules, %d of them outside presets\n",
			files[0], sum.Errors, sum.Warnings, sum.Infos, sum.Rules, sum.RulesOutsidePresets)
	}
	if sum.Errors > 0 {
		return exitCode(1)
	}
	return nil
}

type findingJSON struct {
	Severity lint.Severity `json:"severity"`
	Check    string        `json:"check"`
	Rule     string        `json:"rule"`
	Origin   string        `json:"origin"`
	Message  string        `json:"message"`
}

func findingsJSON(findings []lint.Finding) []findingJSON {
	out := make([]findingJSON, len(findings))
	for i, f := range findings {
		out[i] = findingJSON{f.Severity, f.Check, f.Rule, f.Origin.String(), f.Message}
	}
	return out
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// dryRunDirs gives the variables the values that asbx run would, without
// creating anything.
func dryRunDirs(doc *policy.Document, workspace string) (policy.Dirs, error) {
	dirs, err := currentDirs(workspace)
	dirs.Tmp = canon("/tmp") + "/asbx-dry-run"
	if doc.HomeMode.Value == "throwaway" {
		dirs.Home = canon("/tmp") + "/asbx-home-dry-run"
	}
	return dirs, err
}

// builtinInvariants, in place of a file name, asks for the built-in ones only.
const builtinInvariants = "builtin"

// checkInvariants checks the built-in invariants and those in a file. It
// returns exitCode(1) if one is violated.
func checkInvariants(doc *policy.Document, file, workspace string, asJSON bool) error {
	dirs, err := dryRunDirs(doc, workspace)
	if err != nil {
		return err
	}
	p, err := resolve(doc, dirs)
	if err != nil {
		return err
	}
	all := lint.DefaultInvariants(p)
	if file != builtinInvariants {
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		extra, err := lint.ParseInvariants(file, data, policy.Resolver{Dirs: dirs, Canon: policy.Canon})
		if err != nil {
			return err
		}
		all = append(all, extra...)
	}
	violations := lint.CheckInvariants(p, all)
	if asJSON {
		if err := printInvariantsJSON(doc, len(all), violations); err != nil {
			return err
		}
	} else {
		printInvariants(len(all), violations)
	}
	if len(violations) > 0 {
		return exitCode(1)
	}
	return nil
}

func printInvariants(checked int, violations []lint.Violation) {
	if len(violations) == 0 {
		fmt.Printf("invariants: all %d hold\n", checked)
		return
	}
	fmt.Printf("invariants: %d of %d are violated\n", len(violations), checked)
	for _, v := range violations {
		cause := "allowed by " + ruleAt(v.Decision)
		if v.Allow {
			cause = "must be allowed, but no rule covers it"
			if v.Decision.Rule != "" {
				cause = "must be allowed, but denied by " + ruleAt(v.Decision)
			}
		}
		name := v.Name
		if v.Origin != (policy.Origin{}) {
			name = v.Origin.String()
		}
		fmt.Printf("  %s: %s %s\n    %s\n", name, v.Event.Kind, v.Event.Target, cause)
	}
}

func ruleAt(d policy.Decision) string {
	if d.Origin == (policy.Origin{}) {
		return d.Rule
	}
	return strings.TrimSpace(d.Rule + " at " + d.Origin.String())
}

func printInvariantsJSON(doc *policy.Document, checked int, violations []lint.Violation) error {
	type violation struct {
		Name   string `json:"name"`
		Kind   string `json:"kind"`
		Target string `json:"target"`
		Want   string `json:"want"`
		Rule   string `json:"rule,omitempty"`
		Origin string `json:"origin,omitempty"`
	}
	sum := lint.Summarize(doc, nil)
	out := struct {
		Checked             int         `json:"checked"`
		Violated            int         `json:"violated"`
		Rules               int         `json:"rules"`
		RulesOutsidePresets int         `json:"rules_outside_presets"`
		Violations          []violation `json:"violations"`
	}{checked, len(violations), sum.Rules, sum.RulesOutsidePresets, []violation{}}
	for _, v := range violations {
		want := "deny"
		if v.Allow {
			want = "allow"
		}
		out.Violations = append(out.Violations, violation{v.Name, string(v.Event.Kind), v.Event.Target, want, v.Decision.Rule, v.Decision.Origin.String()})
	}
	return printJSON(out)
}
