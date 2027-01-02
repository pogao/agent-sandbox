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
	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/generate"
	"github.com/pogao/agent-sandbox/internal/netproxy"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

const runUsage = "run [--policy FILE] [--overlay FILE]... [--package-proxy URL] [--allow-paid-models] [--workspace DIR] [--out DIR] [--log denied|actions|all] [--report-allows] [observe's other flags] -- COMMAND"

func run(args []string) error {
	var s session
	var overlays list
	fs := newFlags()
	s.register(fs)
	file := fs.String("policy", "", "")
	fs.Var(&overlays, "overlay", "")
	reportAllows := fs.Bool("report-allows", false, "")
	logFlag := fs.String("log", "", "")
	packageProxy := fs.String("package-proxy", "", "")
	fs.BoolVar(&s.paidOpen, "allow-paid-models", false, "")
	argv, err := parse(fs, runUsage, args)
	if err != nil {
		return err
	}
	if len(s.allowWrite) > 0 {
		return errors.New("--allow-write belongs to observe; with run, the policy decides what may be written")
	}
	level, err := logLevel(*logFlag, *reportAllows)
	if err != nil {
		return err
	}
	if *packageProxy != "" {
		if err := policy.CheckPackageURL(*packageProxy); err != nil {
			return fmt.Errorf("--package-proxy %q: %w", *packageProxy, err)
		}
	}
	var doc *policy.Document
	if *file != "" {
		if doc, err = loadDocument(*file, overlays...); err != nil {
			return err
		}
	}
	if err := s.prepare(argv); err != nil {
		return err
	}
	defer s.cleanup()
	builtin := doc == nil
	chose := ""
	if builtin {
		if doc, *file, chose, err = builtinPolicy(argv[0], &s, overlays, *packageProxy); err != nil {
			return err
		}
	}
	if *packageProxy != "" { // after every file: the flag has the last word
		if err := doc.SetPackageProxy(*packageProxy, policy.Origin{File: "--package-proxy"}); err != nil {
			return err
		}
	}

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
	if s.paidOpen {
		fmt.Fprint(os.Stderr, paidStart(p))
	}
	fmt.Fprint(os.Stderr, chose)
	env := policyEnv(p, parentEnv(), gemrcFile(s.dirs))
	if home != "" {
		if err := fillHome(p, s.dirs.Home, s.dirs.RealHome); err != nil {
			return err
		}
		if err := gitIdentity(s.dirs.Home); err != nil {
			return err
		}
		pointAtHome(env, s.dirs.Home)
		for _, v := range p.EnvSet { // what the policy sets has the last word
			env[v.Name] = v.Value
		}
	}
	notSetUp, err := setUpPackages(p, env, s.dirs, home != "")
	if err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, packageStart(p.Packages, notSetUp, dialCheck, lookupHost))
	for _, n := range setUpUV(p, env, s.dirs) {
		fmt.Fprintf(os.Stderr, "asbx: %s\n", n)
	}

	fmt.Fprint(os.Stderr, credentialEnv(p, env, s.paidOpen, os.LookupEnv))
	// After fillHome, which may then never copy the sign-in of Codex: it is on
	// the sensitive list until setUpCodex opens it.
	codexNotes, codexAfter, err := setUpCodex(p, env, s.paidOpen)
	if err != nil {
		return err
	}
	for _, n := range append(heldNotes(p), codexNotes...) {
		fmt.Fprintf(os.Stderr, "asbx: %s\n", n)
	}
	s.withheld = withheld(env)

	allow := func(target string) bool {
		return policy.Decide(p, event.ProxyEvent(target, s.busy)).Allow
	}
	// A private address passes only when a rule names it; a public name that
	// resolves to one does not.
	literal := func(target string) bool { return isLocalTarget(target) && allow(target) }
	hashed := doc.Files
	if builtin {
		hashed = append([]string{*file}, hashed...)
	}
	hash := hashFiles(hashed)
	if *packageProxy != "" && !builtin { // the built-in default's file holds it
		hash = hashFiles(hashed, "--package-proxy "+*packageProxy)
	}
	t, err := s.execute(backend.Enforce, p, env, netproxy.Config{Allow: allow, AllowLiteral: literal, AllowPaid: s.paidOpen}, nil, level, hash)
	if err != nil {
		return err
	}
	defer fmt.Fprint(os.Stderr, s.logLine)
	fmt.Fprint(os.Stderr, codexAfter())
	hint := presetHint(p, t)
	if builtin && hint != "" {
		hint += fmt.Sprintf(" in %s, and pass that file with --policy", *file)
	}
	fmt.Fprint(os.Stderr, denialReport(p, t, s.tracePath(), *file, overlays, hint))
	if t.ExitCode != 0 {
		if len(s.withheld) > 0 {
			fmt.Fprintf(os.Stderr, "asbx: the command failed. %d environment variables were kept from it; asbx trace summary %s names them\n", len(s.withheld), s.tracePath())
		}
		return exitCode(t.ExitCode)
	}
	return nil
}

// builtinPolicy loads the built-in default for a command. It writes what it
// chose to the output directory, which the run may not change, for the report
// and as a start for a policy file, and returns the line that says so.
func builtinPolicy(command string, s *session, overlays []string, packageProxy string) (*policy.Document, string, string, error) {
	names := presets.Default(command, s.dirs.Workspace)
	doc, err := policy.Loader{Presets: presets.FS}.LoadBuiltin(names, overlays...)
	if err != nil {
		return nil, "", "", err
	}
	file := filepath.Join(s.out, "default-policy.yaml")
	text := fmt.Sprintf("# The built-in default that asbx run chose for %s. To change it, copy this file\n# and pass it with --policy.\nversion: 0\nextends: [%s]\n",
		filepath.Base(command), strings.Join(names, ", "))
	if packageProxy != "" { // CheckPackageURL refuses quotes
		text += fmt.Sprintf("# From --package-proxy.\npackages:\n  proxy: '%s'\n", packageProxy)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		return nil, "", "", err
	}
	with := "no preset for the agent"
	if len(names) > 1 {
		with = strings.Join(names[1:], " and ")
	}
	return doc, file, fmt.Sprintf("asbx: no --policy, so the built-in default with %s: a throwaway home, and writes only in the workspace. %s holds it\n", with, file), nil
}

// gitIdentity gives a throwaway home a git identity of its own, unless
// home.copy_in brought one. A copy of the owner's ~/.gitconfig could carry a
// token in a URL or a header.
func gitIdentity(home string) error {
	file := filepath.Join(home, ".gitconfig")
	if _, err := os.Lstat(file); err == nil {
		return nil
	}
	return os.WriteFile(file, []byte("# Written by asbx for one run with a throwaway home.\n[user]\n\tname = asbx agent\n\temail = agent@asbx.invalid\n"), 0o600)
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
// through. The variables of a package proxy replace what env.pass brings, and
// env.set has the last word, because somebody wrote it. gemrc is the file that
// GEMRC names.
func policyEnv(p *policy.Policy, parent map[string]string, gemrc string) map[string]string {
	env := map[string]string{}
	for name, value := range parent {
		if matchesName(p.EnvPass, name) {
			env[name] = value
		}
	}
	for name, value := range p.Packages.ClientEnv(gemrc) {
		env[name] = value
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

func hashFiles(files []string, more ...string) string {
	h := sha256.New()
	for _, f := range files {
		data, _ := os.ReadFile(f)
		fmt.Fprintf(h, "%d\n%s", len(data), data)
	}
	for _, m := range more {
		fmt.Fprintf(h, "%d\n%s", len(m), m)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// judged puts a run together with the presets that may fit it.
func judged(p *policy.Policy, t *event.Trace) generate.Judged {
	l := policy.Loader{Presets: presets.FS}
	program := cmp.Or(t.Agent, path.Base(t.Executable))
	known := map[string]*policy.Policy{}
	for _, name := range l.PresetNames() {
		if agent, ok := strings.CutPrefix(name, "agent/"); ok && agent != program || name == "default" {
			continue // another agent's preset may cover the same path by chance; the default is not one to add
		}
		if strings.HasPrefix(name, "login/") {
			continue // a login hands the run a credential; only a person adds one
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

// heldNotes names the links in ${state} that the policy's rules did not
// follow. Those on the way to the sign-in that asbx keeps for Codex are named
// by setUpCodex.
func heldNotes(p *policy.Policy) []string {
	var out []string
	kept := p.Dirs.CodexLogin()
	for _, l := range p.HeldLinks {
		if !foldedWithin(l, kept) && !foldedWithin(kept, l) {
			out = append(out, fmt.Sprintf("%s is a link, which an earlier run may have left in a directory of asbx's own; the rules for what lies below it do not follow it, so the run cannot use it", tilde(p.Dirs, l)))
		}
	}
	return out
}

// tilde writes a path the way a policy would.
func tilde(d policy.Dirs, target string) string {
	for _, v := range []struct{ dir, name string }{{d.Workspace, "${workspace}"}, {d.Tmp, "${tmp}"}, {d.State(), "${state}"}, {d.Home, "~"}, {d.RealHome, "${realhome}"}} {
		if v.dir == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(target, v.dir); ok && (rest == "" || rest[0] == '/') {
			return v.name + rest
		}
	}
	return target
}
