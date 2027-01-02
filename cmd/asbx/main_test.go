package main

import (
	"flag"
	"regexp"
	"strings"
	"testing"
)

// flagsNamed lists the flags a usage text names. run's text names observe's
// flags as "[observe's other flags]".
func flagsNamed(usage string) map[string]bool {
	if strings.Contains(usage, "[observe's other flags]") {
		usage += " " + observeUsage
	}
	named := map[string]bool{}
	for _, m := range regexp.MustCompile(`--([a-z][a-z0-9-]*)`).FindAllStringSubmatch(usage, -1) {
		named[m[1]] = true
	}
	return named
}

// Every flag that a command takes is in its usage text, and every flag that
// its usage text names is one that it takes. A flag that is missing from the
// text is one nobody finds.
func TestUsageNamesEveryFlag(t *testing.T) {
	var got *flag.FlagSet
	var gotUsage string
	t.Cleanup(func() { parsing = nil })
	parsing = func(fs *flag.FlagSet, usage string) { got, gotUsage = fs, usage }
	for name, c := range commands {
		got, gotUsage = nil, ""
		// A flag that no command has stops every command in parse, before it
		// does anything, with every flag of the command defined.
		err := c.run([]string{"--no-such-flag-in-any-command"})
		if err == nil || !strings.Contains(err.Error(), "flag provided but not defined") {
			t.Errorf("asbx %s with an unknown flag: %v", name, err)
			continue
		}
		if got == nil || gotUsage != c.usage {
			t.Errorf("asbx %s does not give parse its own usage text: %q", name, gotUsage)
			continue
		}
		named := flagsNamed(c.usage)
		got.VisitAll(func(f *flag.Flag) {
			if !named[f.Name] {
				t.Errorf("asbx %s takes --%s, but its usage text does not name it:\n  asbx %s", name, f.Name, c.usage)
			}
		})
		for flagName := range named {
			if got.Lookup(flagName) == nil {
				t.Errorf("the usage text of asbx %s names --%s, which it does not take", name, flagName)
			}
		}
	}
}

// Every command that needs --policy says so when it is missing, rather than
// failing to open a file without a name.
func TestCommandsSayThatPolicyIsRequired(t *testing.T) {
	for name, c := range commands {
		if !strings.Contains(c.usage+" ", " --policy FILE ") {
			continue
		}
		args := []string{"trace.jsonl"}
		switch name {
		case "policy explain":
			args = []string{"fs.read", "/x"}
		case "policy show", "policy describe", "policy compile":
			args = nil
		}
		if err := c.run(args); err == nil || err.Error() != "--policy FILE is required" {
			t.Errorf("asbx %s without --policy: %v", name, err)
		}
	}
}
