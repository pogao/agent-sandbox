package lint

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// RealHomeAgent is the check for an agent preset in a policy that gives the
// run the account's real home.
const RealHomeAgent = "real-home-agent"

// agentState is where the agent of a preset keeps its login and the record of
// its past sessions. Claude Code: looked up in its documents for version
// 2.1.352. opencode: its data directory measured with version 2.7.0 (opencode
// debug paths), the files in it looked up.
var agentState = map[string]struct {
	agent    string
	login    []string
	sessions []string
}{
	"agent/claude":   {"Claude Code", []string{"~/.claude/.credentials.json"}, []string{"~/.claude/projects/", "~/.claude/history.jsonl"}},
	"agent/opencode": {"opencode", []string{"~/.local/share/opencode/auth.json"}, []string{"~/.local/share/opencode/opencode.db"}},
}

// RealHomeAgentOf returns the finding of the real-home-agent check for a
// policy, which policy generate writes at the top of a draft. doc is the
// document p was resolved from.
func RealHomeAgentOf(p *policy.Policy, doc *policy.Document) (Finding, bool) {
	return newLinter(p).realHomeAgent(doc)
}

// realHomeAgent is the finding for a policy that gives an agent preset the
// account's real home: the run can read the agent's login, and the transcript
// of every session before it, with what the files and commands of those
// sessions showed. It names only the paths that the policy lets the run read.
func (l linter) realHomeAgent(doc *policy.Document) (Finding, bool) {
	if l.p.ThrowawayHome || l.p.Dirs.Home == "" {
		return Finding{}, false
	}
	var names []string
	for _, r := range l.p.Rules() {
		name, ok := strings.CutPrefix(r.Origin.File, "preset:")
		if _, known := agentState[name]; ok && known && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var parts []string
	for _, name := range names {
		s := agentState[name]
		login, sessions := l.readable(s.login), l.readable(s.sessions)
		switch {
		case len(login) > 0 && len(sessions) > 0:
			parts = append(parts, fmt.Sprintf("%s lets the run read the login of %s, %s, and the transcript of every past session, %s", name, s.agent, strings.Join(login, ", "), strings.Join(sessions, ", ")))
		case len(login) > 0:
			parts = append(parts, fmt.Sprintf("%s lets the run read the login of %s, %s", name, s.agent, strings.Join(login, ", ")))
		case len(sessions) > 0:
			parts = append(parts, fmt.Sprintf("%s lets the run read the transcript of every past session of %s, %s", name, s.agent, strings.Join(sessions, ", ")))
		}
	}
	if len(parts) == 0 {
		return Finding{}, false
	}
	rule, origin := "home.mode "+doc.HomeMode.Value, doc.HomeMode.Origin
	if doc.HomeMode.Value == "" {
		rule, origin = "home.mode not set, so real", policy.Origin{File: "preset:" + names[0]}
	}
	return Finding{Warning, RealHomeAgent, rule, origin, fmt.Sprintf(
		"with the account's real home, %s. A transcript holds what the files and commands of that session showed, secrets too, and a run can be told to send what it reads. Give the run a throwaway home (home.mode: throwaway, with copy_in for what the agent needs), or keep this policy for runs on content you trust.",
		strings.Join(parts, "; "))}, true
}

// readable returns the paths of a list under ~ that the policy lets the run
// read. A path that ends in / stands for the files in that directory.
func (l linter) readable(paths []string) []string {
	var out []string
	for _, p := range paths {
		target := l.p.Dirs.Home + strings.TrimPrefix(p, "~")
		if strings.HasSuffix(target, "/") {
			target += "project/session.jsonl"
		}
		if l.allowed(event.FSRead, "", target) {
			out = append(out, p)
		}
	}
	return out
}
