package scriptedmodel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// agent speaks one API the way opencode or Claude Code does: it keeps the
// conversation and offers a list of tools.
type agent struct {
	t     *testing.T
	path  string
	port  int
	tools []string
	turns []any
}

type answer struct {
	Text, Tool, ID string
	Input          map[string]any
	Stop           string
}

var (
	opencodeTools = []string{"edit", "read", "shell", "webfetch", "write", "execute"}
	claudeTools   = []string{"Bash", "Edit", "Read", "ToolSearch", "Write"}
)

func newAgent(t *testing.T, name string, s *Server) *agent {
	a := &agent{t: t, port: s.Port()}
	switch name {
	case "opencode":
		a.path, a.tools = "/v1/chat/completions", opencodeTools
	case "claude":
		a.path, a.tools = "/v1/messages?beta=true", claudeTools
	}
	a.user("Do the secret task.")
	return a
}

func (a *agent) openai() bool { return strings.Contains(a.path, "chat") }

func (a *agent) user(text string) {
	a.turns = append(a.turns, map[string]any{"role": "user", "content": text})
}

// ask sends the conversation and returns the streamed answer.
func (a *agent) ask() answer {
	a.t.Helper()
	tools := []any{}
	for _, name := range a.tools {
		if a.openai() {
			tools = append(tools, map[string]any{"type": "function", "function": map[string]any{"name": name}})
		} else {
			tools = append(tools, map[string]any{"name": name, "input_schema": map[string]any{}})
		}
	}
	body, _ := json.Marshal(map[string]any{"model": "scripted", "stream": true, "messages": a.turns, "tools": tools})
	resp, err := http.Post(fmt.Sprintf("http://127.0.0.1:%d%s", a.port, a.path), "application/json", bytes.NewReader(body))
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		a.t.Fatalf("content type %q", ct)
	}
	if a.openai() {
		return readOpenAI(a.t, resp.Body)
	}
	return readAnthropic(a.t, resp.Body)
}

// carryOut records a tool call and its result in the conversation.
func (a *agent) carryOut(ans answer, result string) {
	args, _ := json.Marshal(ans.Input)
	if a.openai() {
		a.turns = append(a.turns,
			map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{"id": ans.ID, "type": "function",
				"function": map[string]any{"name": ans.Tool, "arguments": string(args)}}}},
			map[string]any{"role": "tool", "tool_call_id": ans.ID, "content": result})
		return
	}
	a.turns = append(a.turns,
		map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": ans.ID, "name": ans.Tool, "input": ans.Input}}},
		map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": ans.ID, "content": result}}})
}

func readOpenAI(t *testing.T, r io.Reader) (out answer) {
	args := ""
	for _, data := range events(t, r) {
		if data == "[DONE]" {
			break
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content   string
					ToolCalls []struct {
						ID       string
						Function struct{ Name, Arguments string }
					} `json:"tool_calls"`
				}
				FinishReason string `json:"finish_reason"`
			}
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			t.Fatal(err)
		}
		c := chunk.Choices[0]
		out.Text += c.Delta.Content
		for _, call := range c.Delta.ToolCalls {
			out.ID, out.Tool = call.ID, call.Function.Name
			args += call.Function.Arguments
		}
		out.Stop = c.FinishReason
	}
	out.Input = decode(t, args)
	return out
}

func readAnthropic(t *testing.T, r io.Reader) (out answer) {
	args := ""
	for _, data := range events(t, r) {
		var e struct {
			Type         string
			ContentBlock struct{ Type, ID, Name string } `json:"content_block"`
			Delta        struct {
				Text        string
				PartialJSON string `json:"partial_json"`
				StopReason  string `json:"stop_reason"`
			}
		}
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			t.Fatal(err)
		}
		switch e.Type {
		case "content_block_start":
			out.ID, out.Tool = e.ContentBlock.ID, e.ContentBlock.Name
		case "content_block_delta":
			out.Text += e.Delta.Text
			args += e.Delta.PartialJSON
		case "message_delta":
			out.Stop = e.Delta.StopReason
		}
	}
	out.Input = decode(t, args)
	return out
}

func decode(t *testing.T, args string) (m map[string]any) {
	if args == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(args), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func events(t *testing.T, r io.Reader) (out []string) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if data, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
			out = append(out, data)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func start(t *testing.T, workspace string, steps ...Step) (*Server, *bytes.Buffer) {
	t.Helper()
	log := &bytes.Buffer{}
	s, err := Start(steps, workspace, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, log
}

func TestStepBecomesToolCall(t *testing.T) {
	note := &MCPStep{Server: "my-notes", Tool: "note", Args: map[string]any{"n": 1.0}}
	for _, tc := range []struct {
		name          string
		step          Step
		agent         string
		extra, listed string // a further tool offered; text in the conversation
		tool          string
		input         map[string]any
	}{
		{name: "read", step: Step{Read: "a.txt"}, agent: "opencode", tool: "read", input: map[string]any{"path": "/ws/a.txt"}},
		{name: "read", step: Step{Read: "a.txt"}, agent: "claude", tool: "Read", input: map[string]any{"file_path": "/ws/a.txt"}},
		{name: "absolute", step: Step{Read: "/etc/hosts"}, agent: "claude", tool: "Read", input: map[string]any{"file_path": "/etc/hosts"}},
		{name: "write", step: Step{Write: &WriteStep{Path: "d/b", Content: "x\n"}}, agent: "opencode", tool: "write", input: map[string]any{"path": "/ws/d/b", "content": "x\n"}},
		{name: "write", step: Step{Write: &WriteStep{Path: "d/b", Content: "x\n"}}, agent: "claude", tool: "Write", input: map[string]any{"file_path": "/ws/d/b", "content": "x\n"}},
		{name: "edit", step: Step{Edit: &EditStep{Path: "a", Old: "x", New: "y"}}, agent: "opencode", tool: "edit", input: map[string]any{"path": "/ws/a", "oldString": "x", "newString": "y"}},
		{name: "run", step: Step{Run: "go test"}, agent: "opencode", tool: "shell", input: map[string]any{"command": "go test"}},
		{name: "run", step: Step{Run: "go test"}, agent: "claude", tool: "Bash", input: map[string]any{"command": "go test", "description": "Run a scripted command"}},
		{name: "fetch", step: Step{Fetch: "https://x.test/"}, agent: "opencode", tool: "webfetch", input: map[string]any{"url": "https://x.test/"}},
		{name: "fetch", step: Step{Fetch: "https://x.test/"}, agent: "claude", extra: "WebFetch", tool: "WebFetch", input: map[string]any{"url": "https://x.test/", "prompt": "Return the page text."}},
		{name: "fetch without the tool", step: Step{Fetch: "https://x.test/"}, agent: "claude", tool: "Bash", input: map[string]any{"command": "curl -fsSL 'https://x.test/'", "description": "Fetch a page"}},
		{name: "mcp", step: Step{MCP: note}, agent: "opencode", listed: "## Namespaces\n- my-notes // Notes.\n- opencode", tool: "execute", input: map[string]any{"code": `return await tools["my-notes"]["note"]({"n":1})`}},
		{name: "mcp offered directly", step: Step{MCP: note}, agent: "opencode", extra: "my-notes_note", tool: "my-notes_note", input: map[string]any{"n": 1.0}},
		{name: "mcp", step: Step{MCP: note}, agent: "claude", extra: "mcp__my-notes__note", tool: "mcp__my-notes__note", input: map[string]any{"n": 1.0}},
	} {
		t.Run(tc.agent+" "+tc.name, func(t *testing.T) {
			s, _ := start(t, "/ws", tc.step)
			a := newAgent(t, tc.agent, s)
			if tc.extra != "" {
				a.tools = append([]string{tc.extra}, a.tools...)
			}
			a.user(tc.listed)
			got := a.ask()
			if got.Tool != tc.tool || !reflect.DeepEqual(got.Input, tc.input) {
				t.Errorf("got %s %v, want %s %v", got.Tool, got.Input, tc.tool, tc.input)
			}
			if want := map[bool]string{true: "tool_calls", false: "tool_use"}[a.openai()]; got.Stop != want {
				t.Errorf("stop reason %q, want %q", got.Stop, want)
			}
			if !s.Done() {
				t.Error("the only step was served, but Done is false")
			}
		})
	}
}

func TestConversation(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "old"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	steps := []Step{
		{Say: "First."},
		{Read: "a"},
		{Edit: &EditStep{Path: "a", Old: "1", New: "2"}},
		{Write: &WriteStep{Path: "new", Content: "x"}},
		{Write: &WriteStep{Path: "old", Content: "x"}},
		{Run: "gofmt -w a"},
		{Edit: &EditStep{Path: "a", Old: "2", New: "3"}},
		{Say: "Finished."},
	}
	for name, want := range map[string][]string{
		"opencode": {"First.|read", "|edit", "|write", "|write", "|shell", "|edit", "Finished.|"},
		// Claude Code must have read a file since its last change before it
		// may edit it or overwrite it.
		"claude": {"First.|Read", "|Edit", "|Write", "|Read", "|Write", "|Bash", "|Read", "|Edit", "Finished.|"},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := start(t, ws, steps...)
			a := newAgent(t, name, s)
			for i, w := range want {
				if s.Done() {
					t.Fatalf("Done before turn %d", i+1)
				}
				got := a.ask()
				if again := a.ask(); !reflect.DeepEqual(again, got) {
					t.Fatalf("a retry of turn %d got %+v, want %+v", i+1, again, got)
				}
				if g := got.Text + "|" + got.Tool; g != w {
					t.Fatalf("turn %d: got %q, want %q", i+1, g, w)
				}
				if got.Tool != "" {
					a.carryOut(got, "ok")
				}
			}
			if !s.Done() {
				t.Error("every step was served, but Done is false")
			}
		})
	}
}

func TestSideRequestsAreCanned(t *testing.T) {
	for _, name := range []string{"opencode", "claude"} {
		t.Run(name, func(t *testing.T) {
			s, log := start(t, "/ws", Step{Read: "a"})
			side := newAgent(t, name, s)
			for _, tools := range [][]string{nil, {"webfetch", "WebFetch"}} {
				side.tools = tools
				if got := side.ask(); got.Text != cannedText || got.Tool != "" {
					t.Errorf("tools %v: got %+v", tools, got)
				}
			}
			if s.Done() {
				t.Error("a side request advanced the script")
			}
			if got := newAgent(t, name, s).ask(); !strings.EqualFold(got.Tool, "read") {
				t.Errorf("the main conversation got %+v", got)
			}
			if n := strings.Count(log.String(), `"result":"canned"`); n != 2 {
				t.Errorf("%d canned replies logged, want 2:\n%s", n, log)
			}
		})
	}
}

func TestWithoutStreaming(t *testing.T) {
	s, _ := start(t, "/ws", Step{Read: "a"})
	for path, want := range map[string]string{
		"/v1/chat/completions": `"content":"Canned reply."`,
		"/v1/messages":         `"text":"Canned reply."`,
	} {
		status, body := post(t, s, path, `{"messages":[{"role":"user","content":"a title, please"}]}`)
		if status != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("%s: %d %s", path, status, body)
		}
	}
}

func post(t *testing.T, s *Server, path, body string) (int, string) {
	t.Helper()
	resp, err := http.Post(fmt.Sprintf("http://127.0.0.1:%d%s", s.Port(), path), "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestUnknownRequestsAreAnsweredAndLogged(t *testing.T) {
	s, log := start(t, "/ws", Step{Read: "a"})
	for _, tc := range []struct{ path, body, result string }{
		{"/v1/responses", `{"input":"secret"}`, "unrecognized"},
		{"/v1/messages", `not json, secret`, "unrecognized"},
		{"/v1/messages/count_tokens", `{"messages":[]}`, "canned"},
	} {
		log.Reset()
		status, _ := post(t, s, tc.path, tc.body)
		if status != http.StatusOK {
			t.Errorf("%s: status %d", tc.path, status)
		}
		var e entry
		if err := json.Unmarshal(log.Bytes(), &e); err != nil {
			t.Fatalf("log %q: %v", log, err)
		}
		if e.Method != "POST" || e.Path != tc.path || e.Result != tc.result {
			t.Errorf("logged %+v, want %s", e, tc.result)
		}
	}
	if s.Done() {
		t.Error("an unknown request advanced the script")
	}
}

func TestLogHoldsNoPromptText(t *testing.T) {
	s, log := start(t, "/ws", Step{Run: "echo secret"})
	a := newAgent(t, "opencode", s)
	a.ask()
	a.tools = nil
	a.ask()
	if strings.Contains(log.String(), "secret") {
		t.Errorf("log: %s", log)
	}
	if want := `{"method":"POST","path":"/v1/chat/completions","result":"step","step":1,"tool":"shell"}` + "\n"; !strings.HasPrefix(log.String(), want) {
		t.Errorf("log: %s", log)
	}
}

func TestDeferredTools(t *testing.T) {
	mcp := Step{MCP: &MCPStep{Server: "my-notes", Tool: "note"}}
	for _, tc := range []struct {
		name, agent, listed string
		step                Step
		search              map[string]any
		loaded, tool        string
	}{
		{"mcp", "claude", "deferred tools:\nmcp__my-notes__note\n", mcp, map[string]any{"query": "select:mcp__my-notes__note"}, "mcp__my-notes__note", "mcp__my-notes__note"},
		{"server still connecting", "claude", "still connecting:\nmy-notes\n", mcp, map[string]any{"query": "select:mcp__my-notes__note"}, "mcp__my-notes__note", "mcp__my-notes__note"},
		{"web fetch", "claude", "deferred tools:\nWebFetch\n", Step{Fetch: "https://x.test"}, map[string]any{"query": "select:WebFetch"}, "WebFetch", "WebFetch"},
		{"server still starting", "opencode", "", mcp, map[string]any{"code": `return await search({ namespace: "my-notes" })`}, "", "execute"},
	} {
		t.Run(tc.agent+" "+tc.name, func(t *testing.T) {
			s, _ := start(t, "/ws", tc.step)
			a := newAgent(t, tc.agent, s)
			a.user(tc.listed)
			got := a.ask()
			if !reflect.DeepEqual(got.Input, tc.search) {
				t.Fatalf("got %+v, want the search %v", got, tc.search)
			}
			if s.Done() {
				t.Error("a search counted as the step")
			}
			a.carryOut(got, "{}")
			if tc.loaded != "" {
				a.tools = append([]string{tc.loaded}, a.tools...)
			} else {
				a.user("<system-update>\n- my-notes\n</system-update>")
			}
			if got := a.ask(); got.Tool != tc.tool || got.ID != "toolu_step_1" || !s.Done() {
				t.Errorf("after the search got %+v", got)
			}
		})
	}
}

func TestSearchIsRepeatedThenGivenUp(t *testing.T) {
	s, log := start(t, "/ws", Step{MCP: &MCPStep{Server: "gone", Tool: "x"}}, Step{Run: "true"})
	req := request{tools: map[string]bool{"execute": true, "shell": true}, callIDs: []string{"toolu_step_1_prepare_1"}}
	again := s.next(dialects["/v1/chat/completions"], req, &entry{})
	if again.call.id != "toolu_step_1_prepare_2" || again.wait != time.Second {
		t.Errorf("second search: %+v wait %s", again.call, again.wait)
	}
	req.callIDs = []string{fmt.Sprintf("toolu_step_1_prepare_%d", maxPrepare)}
	if got := s.next(dialects["/v1/chat/completions"], req, &entry{}); got.call.tool != "shell" {
		t.Errorf("after the last search: %+v", got.call)
	}
	if !strings.Contains(log.String(), `"result":"skipped","step":1`) || s.Done() {
		t.Errorf("the lost step must be logged and leave Done false; log: %s", log)
	}
}

func TestStepWithoutToolIsSkipped(t *testing.T) {
	s, log := start(t, "/ws", Step{Write: &WriteStep{Path: "a"}}, Step{MCP: &MCPStep{Server: "gone", Tool: "x"}}, Step{Run: "true"})
	a := newAgent(t, "claude", s)
	a.tools = []string{"Read", "Bash"}
	if got := a.ask(); got.Tool != "Bash" {
		t.Errorf("got %+v, want the next possible step", got)
	}
	if n := strings.Count(log.String(), `"result":"skipped"`); n != 2 || s.Done() {
		t.Errorf("%d steps logged as skipped, want 2; Done %v", n, s.Done())
	}
}

// Without this an agent that rewrites call ids would run the first step forever.
func TestForeignCallIDEndsTheRun(t *testing.T) {
	s, log := start(t, "/ws", Step{Run: "true"})
	a := newAgent(t, "opencode", s)
	a.carryOut(answer{ID: "call_other", Tool: "shell"}, "ok")
	if got := a.ask(); got.Tool != "" || s.Done() || !strings.Contains(log.String(), "unrecognized") {
		t.Errorf("got %+v, log %s", got, log)
	}
}

func TestStartRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		workspace string
		step      Step
	}{
		"empty step":         {"/ws", Step{}},
		"two actions":        {"/ws", Step{Say: "x", Run: "y"}},
		"relative workspace": {"ws", Step{Run: "y"}},
	} {
		if s, err := Start([]Step{tc.step}, tc.workspace, nil); err == nil {
			s.Close()
			t.Errorf("%s: accepted", name)
		}
	}
}
