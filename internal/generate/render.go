package generate

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
)

// entry is one line of a policy list with the comment lines around it.
type entry struct {
	Proposal
	before, after []string
	comment       string
}

// YAML renders the draft as a policy file. Every entry carries its evidence.
func (d *Draft) YAML() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Draft from %s of %s, written by asbx policy generate.\n", plural(len(d.study.runs), "trace"), d.study.agents())
	b.WriteString("# The comment on each entry is its evidence. Read the review notes too: they list what was left out.\n")
	b.WriteString("version: 0\n")
	if len(d.Extends) > 0 {
		var names []string
		for _, e := range d.Extends {
			names = append(names, scalar(e))
		}
		fmt.Fprintf(&b, "extends: [%s]", strings.Join(names, ", "))
		if len(d.picked) > 0 {
			b.WriteString("  # picked by asbx; the review notes say why, and what each one grants")
		}
		b.WriteByte('\n')
	}
	var entries []entry
	for _, r := range d.Rules {
		entries = append(entries, entry{Proposal: r, comment: r.comment(len(d.study.runs))})
	}
	writeEntries(&b, entries)
	if len(d.EnvPass)+len(d.EnvSet) > 0 {
		b.WriteString("\nenv:\n")
	}
	if len(d.EnvPass) > 0 {
		b.WriteString("  pass:  # set during the recording; whether they were used cannot be seen\n")
		for _, name := range d.EnvPass {
			fmt.Fprintf(&b, "    - %s\n", scalar(name))
		}
	}
	if len(d.EnvSet) > 0 {
		b.WriteString("  set:\n")
		for _, p := range d.EnvSet {
			fmt.Fprintf(&b, "    %s  # %s\n", p.line(), event.OneLine(p.comment(len(d.study.runs))))
		}
	}
	return b.String()
}

// writeEntries writes the lists of a policy file. The entries are in order of
// section.
func writeEntries(b *strings.Builder, entries []entry) {
	top, list := "", ""
	for _, e := range entries {
		group, name, _ := strings.Cut(e.Section, ".")
		if group != top {
			fmt.Fprintf(b, "\n%s:\n", group)
			top, list = group, ""
		}
		if name != list {
			fmt.Fprintf(b, "  %s:\n", name)
			list = name
		}
		for _, l := range e.before {
			fmt.Fprintf(b, "    # %s\n", event.OneLine(l))
		}
		b.WriteString("    " + e.line())
		if e.comment != "" {
			fmt.Fprintf(b, "  # %s", event.OneLine(e.comment))
		}
		b.WriteByte('\n')
		for _, l := range e.after {
			fmt.Fprintf(b, "    # %s\n", event.OneLine(l))
		}
	}
}

// line is the entry as a policy file writes it: an item of a list, or a pair.
func (p Proposal) line() string {
	if name, value, ok := strings.Cut(p.Pattern, "="); ok && p.Section == "env.set" {
		return name + ": " + scalar(value)
	}
	return "- " + scalar(p.Pattern)
}

var (
	plainScalar = regexp.MustCompile(`^(?:[A-Za-z0-9/_]|~/|\$\{[a-z]+\})(?:[A-Za-z0-9/_.+@*~%=-]|:[0-9*])*$`)
	// notText are plain words and numbers that YAML does not read as text.
	notText = regexp.MustCompile(`^(?i:true|false|null|yes|no|on|off|y|n|[0-9][0-9_.:e+-]*|0[xob][0-9a-f_]+)$`)
)

// scalar writes a string so that YAML reads the same string back.
func scalar(s string) string {
	if plainScalar.MatchString(s) && !notText.MatchString(s) {
		return s
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// Review renders the notes as Markdown.
func (d *Draft) Review() string {
	var b strings.Builder
	b.WriteString("# Review notes\n\n")
	fmt.Fprintf(&b, "%s, %s that a policy decides: %d covered by %s, %d by the draft's %s, %d left for you below.\n",
		plural(len(d.study.runs), "trace"), plural(d.stats.events, "distinct event"), d.stats.presets, strings.Join(d.Extends, " and "),
		d.stats.rules, plural(len(d.Rules), "rule"), d.stats.events-d.stats.presets-d.stats.rules)
	writeNotes(&b, d.Notes)
	return b.String()
}

func writeNotes(b *strings.Builder, notes []Note) {
	for _, n := range notes {
		fmt.Fprintf(b, "\n## %s\n\n%s\n\n", n.Title, n.Advice)
		for _, item := range n.Items[:min(maxItems, len(n.Items))] {
			fmt.Fprintf(b, "- %s\n", event.OneLine(item))
		}
		if more := len(n.Items) - maxItems; more > 0 {
			fmt.Fprintf(b, "- and %d more\n", more)
		}
	}
}
