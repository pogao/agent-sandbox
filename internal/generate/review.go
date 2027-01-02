package generate

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/lint"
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
		"No policy can allow these, so nothing is proposed for them. If the task cannot be done without one, do that step outside the sandbox."},
	{onGuarded, "On the built-in guarded list",
		"A wider rule does not open these; only one that names the place does. They hold credentials, personal files, or what runs later outside the sandbox, so nothing is proposed. If the task needs one, name it in an overlay for the run that needs it (--overlay), or in the policy if every run does."},
	{paidHost, "Refused paid model hosts",
		"The cost guard refuses these hosts whatever the policy says. Point the agent at a free or a scripted model."},
	{closedRegistry, "Public registries that the package proxy closes",
		"With a package proxy, dependencies come only through it, so no rule is proposed for these. The client asked the public registry because it was not pointed at the proxy; each line names the proxy's URL for it. See docs/policy-reference.md for the setting of each client."},
	{ruled, "Denied by a rule",
		"Somebody decided this already, so nothing is proposed. To change the decision, edit the rule that is named."},
	{refusedButCovered, "Refused while recording, but allowed by a preset",
		"The next run may do these. If it should not, add the path under filesystem.deny, or leave the preset out."},
	{directConnection, "Direct connections",
		"The system reports only the port, not the host. If the port belongs to a service on this machine, add localhost:PORT, or localhost:* if the run opens the port itself. Otherwise the client ignores the proxy settings, and no rule can allow it, because only the proxy can reach other machines. Then the options are: configure the tool to use HTTPS_PROXY, use HTTPS where it used another protocol (git over https instead of ssh), do the step outside the sandbox, or leave it blocked."},
	{busyPort, "Loopback ports that belong to other programs",
		"Something outside the sandbox was already listening here, such as a database or another agent. Options: list the port as localhost:PORT if the task needs that very service, which lets the agent do whatever the service allows; start a private copy inside the run; or leave it blocked."},
	{localName, "Public names that lead to this machine or the local network",
		"The proxy refuses these, because a name can be made to point anywhere. If the machine itself is meant, list its address or localhost:PORT."},
	{encryptedHello, "Tunnels with an encrypted client hello",
		"The proxy cannot read the server name inside an encrypted client hello, so a run refuses these unless network.encrypted_hello lists the host, with its port if that is not 443. Browsers send one to every site. Nothing is proposed: add the entry yourself if the task needs it. " + lint.EncryptedHelloRisk},
	{handshake, "Tunnels whose handshake did not name their host",
		"The proxy refused these after it had allowed the host, or, while recording, let them through and noted them, because the TLS handshake named another host, named none, or was not TLS: an address often serves many sites, and the handshake picks one. No rule opens another site this way; if the task needs it, allow it by name. A host whose port 443 carries something other than TLS goes under network.not_tls. asbx log --verdict deny shows what each handshake named."},
	{address, "Addresses instead of host names",
		"An address says nothing about who is behind it, and it may belong to somebody else tomorrow. Options: find the host name and use that, list the literal address if it is yours, or leave it blocked."},
	{socket, "Unix sockets",
		"A socket gives the agent whatever the program behind it can do. If the task needs one, add unix:PATH under network.allow for that socket alone."},
	{searched, "A search of the disk",
		"A program such as find or grep -r looked into many places that have nothing to do with each other. A search skips what it may not see, so nothing is proposed. If the task needs some of these places, add those, or the directory that holds them, under filesystem.read."},
	{trustService, "System services that check certificates",
		"Nothing is proposed for these, on purpose. A program asked the system to check a TLS certificate, because the roots that asbx gives the run in SSL_CERT_FILE and GIT_SSL_CAINFO did not cover it, or because the program does not read them. These services fetch the addresses named in a certificate, outside the sandbox and around the proxy, so a run that makes its own certificate could send data anywhere. docs/troubleshooting.md, \"A program cannot check a TLS certificate\", has the options."},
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
	case platformOp, trustService:
		line = a.RawOp // one line for each operation
	case searched:
		line = strings.Join(a.procs, ", ")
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
			switch t.topic {
			case platformOp, trustService:
				line += arguments(from)
			case searched:
				line += areas(from)
			}
			note.Items = append(note.Items, line+"  ["+Proposal{from: from}.Evidence().text(len(n.study.runs))+"]")
		}
		out = append(out, note)
	}
	return append(out, n.notes...)
}

// areas names the places that a search looked into.
func areas(from []*access) string {
	const most = 12
	names := map[string]bool{}
	for _, a := range from {
		names[a.at.area()] = true
	}
	list := homeFirst(names)
	s := " in " + plural(len(list), "place") + ": " + strings.Join(list[:min(most, len(list))], ", ")
	if len(list) > most {
		s += fmt.Sprintf(", and %d more", len(list)-most)
	}
	return s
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
		Advice: "Each covers paths or hosts that no trace used, so that the next run does not fail on a new name. Narrow the ones that say too much. What the agent writes to a shared cache is used later by programs outside the sandbox; env.set can move a cache into ${state} instead, as toolchain/go and toolchain/node do."}
	var loopback []string
	for _, p := range rules {
		if s := p.Severity(); s != Low {
			wide.Items = append(wide.Items, fmt.Sprintf("%s: %s, severity %s  [%s]", p.Section, p.Pattern, s, p.comment(total)))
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
	if items := credentials(need); len(items) > 0 {
		n.notes = append(n.notes, Note{Title: "Files that may hold credentials",
			Advice: "They are not on the sensitive list, so the draft allows what the runs did. An agent needs its own login; it does not need anybody else's. Remove the entries it can do without, or deny the file.", Items: items})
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

var credentialName = regexp.MustCompile(`(?i)(?:^|[._-])(?:auth|credentials?|secrets?|tokens?|passwords?)(?:[._-]|$)|^\.(?:npmrc|pypirc|pgpass)$|^hosts\.yml$|\.(?:pem|key|p12|keychain|keychain-db)$`)

// credentials lists files outside the run's own directories whose names say
// that they hold a login.
func credentials(need []*access) []string {
	items := map[string]bool{}
	for _, a := range need {
		installed := a.at.root == "" && len(a.at.segs) > 0 && slices.Contains([]string{"opt", "usr", "System", "Applications"}, a.at.segs[0])
		if (a.Kind == event.FSRead || a.Kind == event.FSWrite) && !a.at.own() && !installed && credentialName.MatchString(a.at.last()) {
			items[a.at.String()+by(a.procs)] = true
		}
	}
	return sortedKeys(items)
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
		at := parsePlace(p.Pattern)
		dir, _ := at.parent()
		above, _ := dir.parent()
		// Data that a program made itself is not configuration.
		if p.Section == "filesystem.write" && !at.own() && !isOneOf(stateHomes, above) && !isOneOf(packageDirs, dir) && strings.Contains(p.Pattern, "*") {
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
