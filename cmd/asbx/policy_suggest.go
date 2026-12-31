package main

import (
	"fmt"
	"os"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/generate"
	"github.com/pogao/agent-sandbox/internal/policy"
)

const suggestUsage = "policy suggest --policy FILE [--overlay FILE]... [--pick narrow|general] [--setting tight|default|loose] [--siblings N] [--subdomains N] [--state-dirs=BOOL] TRACE..."

// policySuggest prints additions for recorded denials. It never edits a file.
func policySuggest(args []string) error {
	fs := newFlags(suggestUsage)
	var overlays list
	file := fs.String("policy", "", "")
	fs.Var(&overlays, "overlay", "")
	pick := fs.String("pick", "narrow", "")
	thresholds := thresholdFlags(fs)
	paths, err := parse(fs, suggestUsage, args)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return usageError(suggestUsage)
	}
	if *pick != "narrow" && *pick != "general" {
		return fmt.Errorf("--pick %q: use narrow or general", *pick)
	}
	opts, err := thresholds()
	if err != nil {
		return err
	}
	doc, err := loadDocument(*file, overlays...)
	if err != nil {
		return err
	}
	in, err := readTraces(paths)
	if err != nil {
		return err
	}
	adv, err := generate.Suggest(doc, in, opts)
	if err != nil {
		return err
	}
	for _, t := range in {
		p, err := resolve(doc, policy.DirsOf(t.Trace))
		if err != nil {
			return err
		}
		if hint := presetHint(p, t.Trace); hint != "" {
			fmt.Printf("# %s\n", event.OneLine(t.Name+": "+hint))
		}
	}
	fmt.Print(adv.YAML(*pick == "general"))
	fmt.Fprint(os.Stderr, adv.Review())
	return nil
}
