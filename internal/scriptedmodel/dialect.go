package scriptedmodel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
)

// request is what the server needs to know from either API.
type request struct {
	model   string
	stream  bool
	tools   map[string]bool // tools with a schema in the request
	callIDs []string        // tool calls already in the conversation, oldest first
	text    string          // message text, searched for the names of tools without a schema; never logged
}

func (r request) offers(names ...string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return r.tools[n] })
}

// deferred reports whether Claude Code lists a tool, or an MCP server that is
// still starting, by name only. ToolSearch loads the schema.
func (r request) deferred(name string) bool {
	return r.tools["ToolSearch"] && r.hasLine(regexp.QuoteMeta(name))
}

// namespace reports whether opencode has listed an MCP server, or found its
// tools, for use inside "execute".
func (r request) namespace(server string) bool {
	return r.hasLine(`\s*- ` + regexp.QuoteMeta(server) + `( //.*)?`)
}

func (r request) hasLine(pattern string) bool {
	return regexp.MustCompile(`(?m)^` + pattern + `$`).MatchString(r.text)
}

type dialect struct {
	parse     func(body []byte) (request, error)
	reply     func(w http.ResponseWriter, req request, id string, r reply)
	translate func(s *Server, i int, req request) action
}

var dialects = map[string]*dialect{
	"/v1/chat/completions": {parse: parseOpenAI, reply: replyOpenAI, translate: translateOpencode},
	"/v1/messages":         {parse: parseAnthropic, reply: replyAnthropic, translate: translateClaude},
}

func parseOpenAI(body []byte) (request, error) {
	var in struct {
		Model  string
		Stream bool
		Tools  []struct {
			Function struct{ Name string }
		}
		Messages []struct {
			Content   any
			ToolCalls []struct{ ID string } `json:"tool_calls"`
		}
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return request{}, err
	}
	req := request{model: in.Model, stream: in.Stream, tools: map[string]bool{}}
	for _, t := range in.Tools {
		req.tools[t.Function.Name] = true
	}
	for _, m := range in.Messages {
		if text, ok := m.Content.(string); ok {
			req.text += text + "\n"
		}
		for _, c := range m.ToolCalls {
			req.callIDs = append(req.callIDs, c.ID)
		}
	}
	return req, nil
}

func replyOpenAI(w http.ResponseWriter, req request, id string, r reply) {
	message := map[string]any{"role": "assistant", "content": r.text}
	finish := "stop"
	if r.call != nil {
		finish = "tool_calls"
		args, _ := json.Marshal(r.call.input)
		message["tool_calls"] = []any{map[string]any{"index": 0, "id": r.call.id, "type": "function",
			"function": map[string]any{"name": r.call.tool, "arguments": string(args)}}}
	}
	usage := map[string]any{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
	out := func(object string, choice map[string]any) map[string]any {
		choice["index"] = 0
		return map[string]any{"id": id, "object": object, "created": 1, "model": req.model, "choices": []any{choice}}
	}
	if !req.stream {
		whole := out("chat.completion", map[string]any{"message": message, "finish_reason": finish})
		whole["usage"] = usage
		writeJSON(w, whole)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	last := out("chat.completion.chunk", map[string]any{"delta": map[string]any{}, "finish_reason": finish})
	last["usage"] = usage
	for _, chunk := range []any{out("chat.completion.chunk", map[string]any{"delta": message, "finish_reason": nil}), last} {
		data, _ := json.Marshal(chunk)
		fmt.Fprintf(w, "data: %s\n\n", data)
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
}

func parseAnthropic(body []byte) (request, error) {
	type block struct{ Type, ID, Text string }
	var in struct {
		Model    string
		Stream   bool
		Tools    []struct{ Name string }
		Messages []struct {
			Content json.RawMessage // a string or blocks
		}
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return request{}, err
	}
	req := request{model: in.Model, stream: in.Stream, tools: map[string]bool{}}
	for _, t := range in.Tools {
		req.tools[t.Name] = true
	}
	for _, m := range in.Messages {
		var blocks []block
		if json.Unmarshal(m.Content, &blocks) != nil {
			var text string
			if err := json.Unmarshal(m.Content, &text); err != nil {
				return request{}, err
			}
			blocks = []block{{Type: "text", Text: text}}
		}
		for _, b := range blocks {
			switch b.Type {
			case "text":
				req.text += b.Text + "\n"
			case "tool_use":
				req.callIDs = append(req.callIDs, b.ID)
			}
		}
	}
	return req, nil
}

func replyAnthropic(w http.ResponseWriter, req request, id string, r reply) {
	content := []map[string]any{}
	stop := "end_turn"
	if r.text != "" {
		content = append(content, map[string]any{"type": "text", "text": r.text})
	}
	if r.call != nil {
		stop = "tool_use"
		content = append(content, map[string]any{"type": "tool_use", "id": r.call.id, "name": r.call.tool, "input": r.call.input})
	}
	message := map[string]any{"id": id, "type": "message", "role": "assistant", "model": req.model, "content": content,
		"stop_reason": stop, "stop_sequence": nil, "usage": map[string]any{"input_tokens": 1, "output_tokens": 1}}
	if !req.stream {
		writeJSON(w, message)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	event := func(kind string, fields map[string]any) {
		fields["type"] = kind
		data, _ := json.Marshal(fields)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind, data)
	}
	message["content"], message["stop_reason"] = []any{}, nil
	event("message_start", map[string]any{"message": message})
	for i, block := range content {
		var start, delta map[string]any
		if block["type"] == "text" {
			start = map[string]any{"type": "text", "text": ""}
			delta = map[string]any{"type": "text_delta", "text": block["text"]}
		} else {
			input, _ := json.Marshal(block["input"])
			start = map[string]any{"type": "tool_use", "id": block["id"], "name": block["name"], "input": map[string]any{}}
			delta = map[string]any{"type": "input_json_delta", "partial_json": string(input)}
		}
		event("content_block_start", map[string]any{"index": i, "content_block": start})
		event("content_block_delta", map[string]any{"index": i, "delta": delta})
		event("content_block_stop", map[string]any{"index": i})
	}
	event("message_delta", map[string]any{"delta": map[string]any{"stop_reason": stop, "stop_sequence": nil}, "usage": map[string]any{"output_tokens": 1}})
	event("message_stop", map[string]any{})
}
