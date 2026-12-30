package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/backend/seatbelt"
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/generate"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

const generateUsage = "policy generate [--extends PRESET]... [--out DIR] [--setting tight|default|loose] [--siblings N] [--subdomains N] [--state-dirs=BOOL] TRACE..."

func policyGenerate(args []string) error {
	fs := newFlags(generateUsage)
	var extends list
	fs.Var(&extends, "extends", "")
	out := fs.String("out", "", "")
	thresholds := thresholdFlags(fs)
	paths, err := parse(fs, generateUsage, args)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return usageError(generateUsage)
	}
	opts, err := thresholds()
	if err != nil {
		return err
	}
	in, err := readTraces(paths)
	if err != nil {
		return err
	}
	// Without base a draft would list the whole operating system.
	chosen := len(extends) > 0
	if !slices.Contains(extends, "base") {
		extends = append(list{"base"}, extends...)
	}
	if !chosen {
		if extends, err = withFitting(extends, in); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "asbx: the recording fits these presets: %s. Name others with --extends\n", strings.Join(extends, ", "))
	}
	base, err := policy.Loader{Presets: presets.FS}.LoadPresets(extends...)
	if err != nil {
		return err
	}
	d, err := generate.Generate(base, extends, in, opts)
	if err != nil {
		return err
	}
	if *out == "" {
		fmt.Print(d.YAML())
		fmt.Fprint(os.Stderr, d.Review())
		return nil
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	if err := createFile(filepath.Join(*out, "policy.yaml"), d.YAML()); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "review.md"), []byte(d.Review()), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "asbx: wrote policy.yaml (%d rules) and review.md to %s\n", len(d.Rules), *out)
	return nil
}

// withFitting adds the presets that answer what the traces show.
func withFitting(extends list, in []generate.Input) (list, error) {
	for _, t := range in {
		doc, err := policy.Loader{Presets: presets.FS}.LoadPresets(extends...)
		if err != nil {
			return nil, err
		}
		p, err := resolve(doc, traceDirs(t.Trace))
		if err != nil {
			return nil, err
		}
		fits, _ := fittingPresets(p, t.Trace)
		for _, f := range fits {
			extends = append(extends, f.Preset)
		}
	}
	return extends, nil
}

// createFile refuses to replace a policy, which somebody may have edited.
func createFile(path, text string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s exists and may have been edited; remove it or choose another --out", path)
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}

// thresholdFlags adds the flags that say how far a rule may generalize. The
// function it returns gives the result once the flags are parsed.
func thresholdFlags(fs *flag.FlagSet) func() (generate.Options, error) {
	setting := fs.String("setting", "default", "")
	siblings := fs.Int("siblings", 0, "")
	subdomains := fs.Int("subdomains", 0, "")
	stateDirs := fs.Bool("state-dirs", false, "")
	return func() (generate.Options, error) {
		t, ok := generate.Settings[*setting]
		if !ok {
			return generate.Options{}, fmt.Errorf("--setting %q: use tight, default, or loose", *setting)
		}
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "siblings":
				t.Siblings = *siblings
			case "subdomains":
				t.Subdomains = *subdomains
			case "state-dirs":
				t.StateDirs = *stateDirs
			}
		})
		return generate.Options{Thresholds: t, Canon: policy.Canon, Baseline: seatbelt.BaselineAllows}, nil
	}
}

func readTraces(paths []string) ([]generate.Input, error) {
	var in []generate.Input
	for _, path := range paths {
		t, err := event.ReadFile(path)
		if err != nil {
			return nil, err
		}
		in = append(in, generate.Input{Name: path, Trace: t})
	}
	return in, nil
}
