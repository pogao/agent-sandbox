package generate

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// Note is something the author has to know or decide that is not a rule.
type Note struct {
	Title  string
	Advice string // what it means and what the options are
	Items  []string
}

// maxItems bounds each list. The trace has the rest.
const maxItems = 25

// topics hold the title and the advice for events that no proposal covers.
var topics = []struct {
	topic
	title, advice string
}{
	{onFloor, "On the built-in sensitive list",
		"No policy can allow these, and the draft does not try. If the task cannot be done without one, do that step outside the sandbox."},
	{paidHost, "Refused paid model hosts",
		"The cost guard refuses these hosts whatever the policy says. Point the agent at a free or a scripted model."},
	{ruled, "Denied by a rule",
		"Somebody decided this already, so nothing is proposed. To change the decision, edit the rule that is named."},
	{directConnection, "Direct connections",
		"This client ignores the proxy settings, and only the proxy can reach other machines, so no rule can allow it. Only the port is known, not the host. Options: configure the tool to use HTTPS_PROXY, use HTTPS where it used another protocol (git over https instead of ssh), do the step outside the sandbox, or leave it blocked."},
	{busyPort, "Loopback ports that belong to other programs",
		"Something outside the sandbox was already listening here, such as a database or another agent. Options: list the port as localhost:PORT if the task needs that very service, which lets the agent do whatever the service allows; start a private copy inside the run; or leave it blocked."},
	{localName, "Public names that lead to this machine or the local network",
		"The proxy refuses these, because a name can be made to point anywhere. If the machine itself is meant, list its address or localhost:PORT."},
	{address, "Addresses instead of host names",
		"An address says nothing about who is behind it, and it may belong to somebody else tomorrow. Options: find the host name and use that, list the literal address if it is yours, or leave it blocked."},
	{socket, "Unix sockets",
		"A socket gives the agent whatever the program behind it can do. If the task needs one, add unix:PATH under network.allow for that socket alone."},
	{platformOp, "System operations the policy language cannot express",
		"The backend's fixed baseline does not cover these. Most programs do without them, so try the draft first. If the run fails for lack of a Mach service, platform.macos.mach_lookup can name it; every use of that is worth a finding."},
	{unresolved, "Events no rule can cover",
		"These were allowed during the recording, but no pattern can describe them. Expect them to be denied."},
}

// notebook collects what goes into the review notes.
type notebook struct {
	study *study
	found map[topic]map[string][]*access
	notes []Note
}

func (n *notebook) add(t topic, a *access, detail string) {
	if n.found == nil {
		n.found = map[topic]map[string][]*access{}
	}
	if n.found[t] == nil {
		n.found[t] = map[string][]*access{}
	}
	line := describe(a)
	switch t {
	case socket:
		detail = socketKind(a.Target)
	case platformOp:
		line = a.RawOp // one line for each operation
	}
	if detail != "" {
		line += ": " + detail
	}
	n.found[t][line] = append(n.found[t][line], a)
}

func describe(a *access) string {
	verb := map[event.Kind]string{
		event.FSRead: "read", event.FSWrite: "write", event.ProcExec: "run",
		event.NetConnect: "connect to", event.NetListen: "listen on",
	}[a.Kind]
	target := a.Target
	switch {
	case strings.HasPrefix(target, "unix:"):
		target = "unix:" + a.at.String()
	case strings.HasPrefix(target, "/"):
		target = a.at.String()
	}
	if a.Verdict == event.Deny {
		return verb + " " + target + " (denied)"
	}
	return verb + " " + target
}

func socketKind(target string) string {
	for _, k := range []struct{ part, text string }{
		{"docker", "the Docker daemon, which can read and change every file on this machine"},
		{"com.apple.launchd.", "a launchd socket, most likely the ssh agent, which signs with your keys"},
		{"ssh-", "most likely an ssh agent, which signs with your keys"},
		{"mDNSResponder", "the system's name lookups; the proxy resolves names, so this can stay blocked"},
		{"syslog", "the system log; harmless to leave blocked"},
	} {
		if strings.Contains(target, k.part) {
			return k.text
		}
	}
	return ""
}

func (n *notebook) finish() []Note {
	var out []Note
	for _, t := range topics {
		lines := n.found[t.topic]
		if len(lines) == 0 {
			continue
		}
		note := Note{Title: t.title, Advice: t.advice}
		for _, line := range slices.Sorted(maps.Keys(lines)) {
			from := lines[line]
			if t.topic == platformOp {
				line += arguments(from)
			}
			note.Items = append(note.Items, line+"  ["+Proposal{from: from}.Evidence().text(len(n.study.runs))+"]")
		}
		out = append(out, note)
	}
	return append(out, n.notes...)
}

// arguments lists what a platform operation was applied to.
func arguments(from []*access) string {
	const most = 12
	names := map[string]bool{}
	for _, a := range from {
		if arg := strings.TrimPrefix(strings.TrimPrefix(a.Target, a.RawOp), " "); arg != "" {
			names[arg] = true
		}
	}
	list := sortedKeys(names)
	if len(list) == 0 {
		return ""
	}
	s := " " + strings.Join(list[:min(most, len(list))], ", ")
	if len(list) > most {
		s += fmt.Sprintf(", and %d more", len(list)-most)
	}
	return s
}

// requests lists what the runs tried to do and observe mode denied.
func (n *notebook) requests(asked []Proposal) {
	if len(asked) == 0 {
		return
	}
	note := Note{Title: "Denied while recording",
		Advice: "The runs tried these and were stopped, so they are requests and not in the draft. If one is needed, add the entry shown, or record again with asbx observe --allow-write PATH. If the runs did their work without it, leave it out."}
	for _, p := range asked {
		note.Items = append(note.Items, fmt.Sprintf("%s: %s  [%s, severity %s]", p.Section, p.Pattern, p.comment(len(n.study.runs)), p.Severity()))
	}
	n.notes = append(n.notes, note)
}

// rules points at the entries of the draft that deserve a second look.
func (n *notebook) rules(rules []Proposal, need []*access) {
	total := len(n.study.runs)
	wide := Note{Title: "Entries that reach beyond what was seen",
		Advice: "Each covers paths or hosts that no trace used, so that the next run does not fail on a new name. Narrow the ones that say too much."}
	var loopback, secrets []string
	for _, p := range rules {
		if s := p.Severity(); s != Low {
			wide.Items = append(wide.Items, fmt.Sprintf("%s: %s, severity %s  [%s]", p.Section, p.Pattern, s, p.comment(total)))
		}
		if at := parsePlace(p.Pattern); len(at.segs) > 0 && slices.ContainsFunc(keychains, func(k place) bool {
			return k.root == at.root && len(at.segs) >= len(k.segs) && overlap(k.segs, at.segs[:len(k.segs)])
		}) {
			secrets = append(secrets, p.Section+": "+p.Pattern)
		}
		if p.Pattern == "localhost:*" {
			ports := map[string]bool{}
			for _, a := range p.from {
				ports[a.Target] = true
			}
			list := sortedKeys(ports)
			loopback = append(loopback, "seen: "+strings.Join(list[:min(8, len(list))], ", "))
		}
	}
	if len(wide.Items) > 0 {
		n.notes = append(n.notes, wide)
	}
	if items := n.readOnly(rules, need); len(items) > 0 {
		n.notes = append(n.notes, Note{Title: "Files that were only read, but become writable",
			Advice: "They lie in a directory the draft makes writable as a whole. If one of them is configuration that other programs act on, such as hooks or commands to start, replace the directory with narrower entries.",
			Items:  items})
	}
	if len(secrets) > 0 {
		n.notes = append(n.notes, Note{Title: "Keychain files",
			Advice: "A keychain holds more than the agent's own login. The files are encrypted, and an agent may keep its own credentials there, so this is allowed but deserves a decision.", Items: secrets})
	}
	if len(loopback) > 0 {
		n.notes = append(n.notes, Note{Title: "Local ports",
			Advice: "The runs opened ports of their own, and the numbers change, so the draft has localhost:*. It covers every port except those that other programs were using when the run started.", Items: loopback})
	}
	if len(n.study.unstable) > 0 {
		n.notes = append(n.notes, Note{Title: "Names that may change",
			Advice: "These look random, but they lie directly in a directory too wide to open up, so the draft names them exactly and the next run may be denied.", Items: sortedKeys(n.study.unstable)})
	}
}

// readOnly lists paths outside the run's own directories that were read and
// never written, and that a directory entry makes writable.
func (n *notebook) readOnly(rules []Proposal, need []*access) []string {
	written := map[string]bool{}
	for _, a := range need {
		if a.Kind == event.FSWrite {
			written[a.at.String()] = true
		}
	}
	var dirs []glob.Pattern
	for _, p := range rules {
		if p.Section == "filesystem.write" && !parsePlace(p.Pattern).own() && strings.Contains(p.Pattern, "*") {
			if pat, err := glob.Parse(rooted(p.Pattern)); err == nil {
				dirs = append(dirs, pat)
			}
		}
	}
	items := map[string]bool{}
	for _, a := range need {
		if name := a.at.String(); a.Kind == event.FSRead && !written[name] && !items[name] {
			for _, d := range dirs {
				if d.Match(rooted(name)) && d.Dir() != rooted(name) {
					items[name] = true
					break
				}
			}
		}
	}
	return sortedKeys(items)
}

// rooted lets the glob package compare paths that start with a variable.
func rooted(text string) string { return "/" + strings.TrimPrefix(text, "/") }

func (n *notebook) environment(secrets, rest []string) {
	if len(secrets) > 0 {
		n.notes = append(n.notes, Note{Title: "Variables that look like secrets",
			Advice: "They were set during the recording, but whether the agent used them cannot be seen. The draft does not pass them on. Add one to env.pass only if the agent cannot work without it.", Items: secrets})
	}
	if len(rest) > 0 {
		n.notes = append(n.notes, Note{Title: "Other variables that are not passed on",
			Advice: "Add the ones the agent or its tools need to env.pass.", Items: []string{strings.Join(rest, " ")}})
	}
}

func (n *notebook) traces() {
	var items []string
	for _, r := range n.study.runs {
		name := cmp.Or(r.Name, "a trace")
		if r.Incomplete != "" {
			items = append(items, name+": may lack events: "+r.Incomplete)
		}
		if r.ExitCode != 0 {
			items = append(items, fmt.Sprintf("%s: the command ended with exit code %d, so it may not have done all its work", name, r.ExitCode))
		}
		if r.Mode == "enforce" {
			items = append(items, name+": recorded in enforce mode, where a denied step hides what comes after it; use asbx policy suggest for it")
		}
	}
	if len(items) > 0 {
		slices.Sort(items)
		n.notes = append(n.notes, Note{Title: "Traces to be careful with", Advice: "The draft can only be as complete as the recording.", Items: items})
	}
}
