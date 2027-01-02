// Command asbx observes a command, enforces a policy on it, and helps write
// the policy. See docs/design.md §7.3.
package main

import (
	"fmt"
	"os"
	"slices"
	"strings"
)

type command struct {
	usage string
	run   func(args []string) error
}

// commands maps "word" or "word word" to its implementation. Each one lives in
// its own file.
var commands = map[string]command{
	"observe":         {observeUsage, observe},
	"run":             {runUsage, run},
	"policy check":    {checkUsage, policyCheck},
	"policy usage":    {usageUsage, policyUsage},
	"policy explain":  {explainUsage, policyExplain},
	"policy show":     {showUsage, policyShow},
	"policy describe": {describeUsage, policyDescribe},
	"policy compile":  {compileUsage, policyCompile},
	"policy generate": {generateUsage, policyGenerate},
	"policy suggest":  {suggestUsage, policySuggest},
	"policy lint":     {lintUsage, policyLint},
	"trace summary":   {summaryUsage, traceSummary},
	"log":             {logUsage, logCommand},
}

// exitCode is an error that sets the exit status without a message.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

func main() {
	args := os.Args[1:]
	for n := min(2, len(args)); n > 0; n-- {
		if c, ok := commands[strings.Join(args[:n], " ")]; ok {
			os.Exit(report(c.run(args[n:])))
		}
	}
	help := len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help"
	if !help {
		fmt.Fprintf(os.Stderr, "asbx: unknown command %q\n\n", strings.Join(args, " "))
	}
	usage()
	if !help {
		os.Exit(2)
	}
}

func report(err error) int {
	switch e := err.(type) {
	case nil:
		return 0
	case exitCode:
		return int(e)
	}
	fmt.Fprintln(os.Stderr, "asbx:", err)
	return 2
}

func usage() {
	var lines []string
	for _, c := range commands {
		lines = append(lines, "  asbx "+c.usage)
	}
	slices.Sort(lines)
	fmt.Fprintf(os.Stderr, "usage:\n%s\n", strings.Join(lines, "\n"))
}
