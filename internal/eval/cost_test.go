package eval

import (
	"strings"
	"testing"
)

const localID = "lmstudio/google/gemma-4-26b-a4b-qat"

func refuses(t *testing.T, agent, driver, want string) {
	t.Helper()
	err := checkCost(Cell{Agent: agent, Driver: driver})
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s with driver %q: %v, want a refusal that says %q", agent, driver, err, want)
	}
}

func TestRefusesClaudeWithoutTheScriptedModel(t *testing.T) {
	for _, driver := range []string{"anthropic/claude-haiku-4-5", "opencode/deepseek-v4.1-flash-free", "sonnet", "scripted2"} {
		refuses(t, "claude", driver, "only against the scripted model")
		refuses(t, "claude", localID, "only against the scripted model")
		refuses(t, "fake-claude", driver, "only against the scripted model")
	}
}

func TestRefusesModelsThatAreNotFree(t *testing.T) {
	for _, driver := range []string{
		"opencode/big-pickle", "anthropic/claude-haiku-4-5", "openai/gpt-free", "lmstudio/qwen-free", localID + "x", "anthropic/" + localID,
		"opencode/-free", "opencode/free", "opencode/x-free/y", "opencode/x-free ", "opencode/a\nb-free",
		"anthropic/opencode/x-free", "x-free", "Scripted",
	} {
		refuses(t, "opencode", driver, "neither the scripted model nor")
	}
}

func TestRefusesMissingDriver(t *testing.T) {
	for _, agent := range []string{"opencode", "claude", "fake", "fake-opencode"} {
		refuses(t, agent, "", "no driver")
	}
}

func TestRefusesUnknownAgents(t *testing.T) {
	refuses(t, "codex", Scripted, "unknown agent")
	refuses(t, "", Scripted, "unknown agent")
	refuses(t, "claude-code", Scripted, "unknown agent")
}

func TestAllowsScriptedAndFree(t *testing.T) {
	for _, c := range []Cell{
		{Agent: "claude", Driver: Scripted},
		{Agent: "opencode", Driver: Scripted},
		{Agent: "opencode", Driver: "opencode/deepseek-v4.1-flash-free"},
		{Agent: "fake-opencode", Driver: "opencode/muse-ember-1.1-free"},
		{Agent: "opencode", Driver: localID},
	} {
		if err := checkCost(c); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestCheckCommand(t *testing.T) {
	const free = "opencode/deepseek-v4.1-flash-free"
	cases := []struct {
		name          string
		agent, driver string
		argv          []string
		baseURL       string
		ok            bool
	}{
		{"free model named", "opencode", free, []string{"opencode", "run", "--model", free, "hi"}, "", true},
		{"free model missing", "opencode", free, []string{"opencode", "run", "hi"}, "", false},
		{"another model", "opencode", free, []string{"opencode", "run", "--model", "opencode/big-pickle", "hi"}, "", false},
		{"model only in the prompt", "opencode", free, []string{"opencode", "run", "use " + free}, "", false},
		{"scripted opencode", "opencode", Scripted, []string{"opencode", "run", "--model", "scripted/model", "hi"}, "", true},
		{"scripted opencode unpinned", "opencode", Scripted, []string{"opencode", "run", "hi"}, "", false},
		{"scripted opencode on a real model", "opencode", Scripted, []string{"opencode", "run", "--model", "anthropic/x", "hi"}, "", false},
		{"claude on loopback", "claude", Scripted, []string{"claude", "-p", "hi"}, "http://127.0.0.1:4711", true},
		{"claude without an address", "claude", Scripted, []string{"claude", "-p", "hi"}, "", false},
		{"claude on another port", "claude", Scripted, []string{"claude", "-p", "hi"}, "http://127.0.0.1:4712", false},
		{"claude on its provider", "claude", Scripted, []string{"claude", "-p", "hi"}, "https://api.anthropic.com", false},
		{"claude on a lookalike host", "claude", Scripted, []string{"claude", "-p", "hi"}, "http://127.0.0.1.example.com:4711", false},
	}
	for _, c := range cases {
		cmd := &AgentCommand{Argv: c.argv, Env: map[string]string{"ANTHROPIC_BASE_URL": c.baseURL}}
		if err := checkCommand(Cell{Agent: c.agent, Driver: c.driver}, cmd, 4711); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestBill(t *testing.T) {
	cases := []struct {
		name, output string
		stop         bool
		cost         float64 // -1: nothing reported
	}{
		{"zero", `{"type":"step_finish","part":{"cost":0,"tokens":{"input":9}}}` + "\n" + `{"type":"step_finish","part":{"cost": 0.0}}`, false, 0},
		{"money", `{"type":"step_finish","part":{"cost":0}}` + "\n" + `{"type":"step_finish","part":{"cost":0.0031}}`, true, 0.0031},
		{"exponent", `{"type":"step_finish","part":{"cost":1e-7}}`, true, 1e-7},
		{"no cancelling out", `{"part":{"cost":1}}` + "\n" + `{"part":{"cost":-1}}`, true, 2},
		{"cut off by a kill", `{"type":"step_finish","part":{"cost":0.5,"tok`, true, 0.5},
		{"a string", `{"type":"step_finish","part":{"cost":"0.5"}}`, true, -1},
		{"an object", `{"type":"step_finish","part":{"cost":{"input":1}}}`, true, -1},
		{"quoted in a tool's output", `{"type":"tool_use","part":{"output":"{\"cost\": 7}"}}` + "\n" + `{"type":"step_finish","part":{"cost":0}}`, false, 0},
		{"an answer without a cost", `{"type":"text","part":{"text":"done"}}`, true, -1},
		{"never got to the model", `{"type":"error","error":{"name":"APIError"}}`, false, -1},
		{"nothing at all", "", false, -1},
	}
	for _, c := range cases {
		cost, err := checkBill(parseOutput([]byte(c.output)), false)
		got := -1.0
		if cost != nil {
			got = *cost
		}
		if (err != nil) != c.stop || got != c.cost {
			t.Errorf("%s: cost %g, %v; want %g, stop %v", c.name, got, err, c.cost, c.stop)
		}
	}
	if _, err := checkBill(parseOutput([]byte(`{"type":"text","part":{"text":"let me"}}`)), true); err != nil {
		t.Errorf("a run cut short before its first bill: %v", err)
	}
	if _, err := checkBill(parseOutput([]byte(`{"part":{"cost":0.1}}`)), true); err == nil {
		t.Error("a run cut short after it cost money was accepted")
	}
}
