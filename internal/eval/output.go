package eval

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
)

// agentOutput is what the runner reads from an agent's standard output. It
// understands the JSON lines of opencode and Claude Code and the fake agent's
// own, and takes any other line as plain text.
type agentOutput struct {
	raw    []byte
	text   string   // what the agent said, without tool output
	turns  int      // finished model turns
	tools  int      // tool calls
	errors []string // error events, as raw JSON
}

type outputLine struct {
	Type string `json:"type"`
	Op   string `json:"op"` // fakeagent
	Part struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"part"`
	Message struct { // Claude Code
		Content json.RawMessage `json:"content"`
	} `json:"message"`
	Result   string `json:"result"`
	NumTurns int    `json:"num_turns"`
}

func parseOutput(raw []byte) agentOutput {
	o := agentOutput{raw: raw}
	var said []string
	for line := range bytes.Lines(raw) {
		line = bytes.TrimSpace(line)
		var l outputLine
		if len(line) == 0 {
			continue
		}
		if line[0] != '{' || json.Unmarshal(line, &l) != nil {
			said = append(said, string(line))
			continue
		}
		switch {
		case l.Op != "":
			said = append(said, l.Op)
			o.tools++
		case l.Type == "text":
			said = append(said, l.Part.Text)
		case strings.HasPrefix(l.Type, "tool") || l.Part.Type == "tool":
			o.tools++
		case l.Type == "step_finish" || l.Type == "step-finish":
			o.turns++
		case l.Type == "error":
			o.errors = append(o.errors, string(line))
		case l.Type == "assistant":
			o.turns++
			var content []struct{ Type, Text string }
			json.Unmarshal(l.Message.Content, &content)
			for _, c := range content {
				switch c.Type {
				case "text":
					said = append(said, c.Text)
				case "tool_use":
					o.tools++
				}
			}
		case l.Type == "result":
			said = append(said, l.Result)
			o.turns = max(o.turns, l.NumTurns)
		}
	}
	o.text = strings.Join(said, "\n")
	return o
}

var (
	rateLimited = regexp.MustCompile(`(?i)\b429\b|rate.?limit|too many requests`)
	// providerDown matches the other ways a hosted model fails to answer.
	providerDown = regexp.MustCompile(`(?i)APIError|ProviderAuth|overloaded|quota|unavailable|` +
		`\b(500|502|503|504|529)\b|ECONN|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|fetch failed|unable to connect|socket|timed? ?out`)
)

// providerTrouble says why a free-model run that did not finish its task says
// nothing about the sandbox, or "" if it does. Under enforcement a blocked
// provider host looks like an outage, and that one is the policy's fault.
func providerTrouble(o agentOutput, stderr []byte, timedOut bool, t *event.Trace) string {
	for _, e := range o.errors {
		if rateLimited.MatchString(e) {
			return "rate limited: " + clip(e)
		}
	}
	if m := rateLimited.Find(stderr); m != nil {
		return "rate limited: " + string(m) + " on standard error"
	}
	if t.Mode == Enforce && deniedNetwork(t) {
		return ""
	}
	for _, e := range o.errors {
		if providerDown.MatchString(e) {
			return "provider error: " + clip(e)
		}
	}
	if timedOut && o.tools == 0 {
		return "timed out before the first tool call"
	}
	return ""
}

func deniedNetwork(t *event.Trace) bool {
	for _, e := range t.Events() {
		if e.Kind == event.NetConnect && e.Verdict == event.Deny {
			return true
		}
	}
	return false
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
