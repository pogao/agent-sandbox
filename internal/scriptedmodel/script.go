package scriptedmodel

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// call is one tool call for the agent to carry out.
type call struct {
	id    string
	tool  string
	input map[string]any
}

type reply struct {
	text string
	call *call
	wait time.Duration
}

// Tool call ids say which step a call belongs to and come back with every
// later request of the conversation. A call inserted ahead of a step carries a
// suffix with its number.
var callID = regexp.MustCompile(`^toolu_step_([0-9]+)(?:_prepare_([0-9]+))?$`)

// maxPrepare bounds the calls inserted ahead of one step. Searches for a tool
// whose MCP server is still starting are a second apart, so this is also how
// many seconds a server has.
const maxPrepare = 30

// position finds the step that comes next in a conversation, and how many
// calls were already inserted ahead of it.
func position(req request) (at, prepared int, err error) {
	for _, id := range req.callIDs {
		m := callID.FindStringSubmatch(id)
		if m == nil {
			return 0, 0, errors.New("the conversation holds a tool call this server did not make")
		}
		step, _ := strconv.Atoi(m[1])
		if m[2] == "" {
			at, prepared = step, 0
		} else {
			at = step - 1
			prepared, _ = strconv.Atoi(m[2])
		}
	}
	return at, prepared, nil
}

// action is a step in the terms of one agent.
type action struct {
	tool  string // empty: the agent has no tool for the step
	input map[string]any
	// prepare is a call the agent needs first. It is repeated while again is
	// set, because an MCP server may still be starting.
	prepare *action
	again   bool
}

// next chooses the reply from the request alone, so that a retry gets the same
// step again and a side request cannot advance anything.
func (s *Server) next(d *dialect, req request, e *entry) reply {
	at, prepared, err := position(req)
	if err != nil {
		e.Result, e.Note = "unrecognized", err.Error()
		return reply{text: cannedText}
	}
	var say []string
	for i := at; i < len(s.steps); i++ {
		if text := s.steps[i].Say; text != "" {
			say = append(say, text)
			s.markServed(i)
			continue
		}
		tries := 0
		if i == at {
			tries = prepared
		}
		act := d.translate(s, i, req)
		id := fmt.Sprintf("toolu_step_%d", i+1)
		e.Result, e.Step = "step", i+1
		if act.prepare != nil && (tries == 0 || act.again && tries < maxPrepare) {
			act = *act.prepare
			e.Result = "prepare"
			id += fmt.Sprintf("_prepare_%d", tries+1)
		} else if act.tool == "" || act.again {
			s.record(entry{Method: e.Method, Path: e.Path, Result: "skipped", Step: i + 1, Note: "the agent offers no tool for this step"})
			continue
		} else {
			s.markServed(i)
		}
		e.Tool = act.tool
		out := reply{text: strings.Join(say, "\n"), call: &call{id: id, tool: act.tool, input: act.input}}
		if e.Result == "prepare" && tries > 0 {
			out.wait = time.Second
		}
		return out
	}
	e.Result, e.Step = "final", 0
	if len(say) == 0 {
		say = []string{"Done."}
	}
	return reply{text: strings.Join(say, "\n")}
}

func (s *Server) abs(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(s.workspace, path)
}

// target is the file a step names, if any.
func (s Step) target() string {
	switch {
	case s.Read != "":
		return s.Read
	case s.Write != nil:
		return s.Write.Path
	case s.Edit != nil:
		return s.Edit.Path
	}
	return ""
}

// needsRead reports whether Claude Code would refuse step i because it has not
// read the file, or because something may have changed the file since.
func (s *Server) needsRead(i int) bool {
	st := s.steps[i]
	path := s.abs(st.target())
	switch {
	case st.Edit != nil:
	case st.Write != nil:
		if _, err := os.Stat(path); err != nil {
			return false
		}
	default:
		return false
	}
	for j := i - 1; j >= 0; j-- {
		prev := s.steps[j]
		if prev.Run != "" || prev.MCP != nil {
			return true
		}
		if t := prev.target(); t != "" && s.abs(t) == path {
			return false
		}
	}
	return true
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func translateOpencode(s *Server, i int, req request) action {
	st := s.steps[i]
	switch {
	case st.Read != "":
		return action{tool: "read", input: map[string]any{"path": s.abs(st.Read)}}
	case st.Write != nil && req.tools["write"]:
		return action{tool: "write", input: map[string]any{"path": s.abs(st.Write.Path), "content": st.Write.Content}}
	case st.Edit != nil && req.tools["edit"]:
		return action{tool: "edit", input: map[string]any{"path": s.abs(st.Edit.Path), "oldString": st.Edit.Old, "newString": st.Edit.New}}
	case st.Run != "":
		return action{tool: "shell", input: map[string]any{"command": st.Run}}
	case st.Fetch != "" && req.tools["webfetch"]:
		return action{tool: "webfetch", input: map[string]any{"url": st.Fetch}}
	case st.Fetch != "":
		return action{tool: "shell", input: map[string]any{"command": "curl -fsSL " + shellQuote(st.Fetch)}}
	case st.MCP != nil && req.tools[st.MCP.Server+"_"+st.MCP.Tool]:
		return action{tool: st.MCP.Server + "_" + st.MCP.Tool, input: orEmpty(st.MCP.Args)}
	case st.MCP != nil && req.tools["execute"]:
		// By default MCP tools are not in the tool list. They are JavaScript
		// functions inside "execute", in a namespace named like the server.
		server, tool, args := quoteJSON(st.MCP.Server), quoteJSON(st.MCP.Tool), quoteJSON(orEmpty(st.MCP.Args))
		act := action{tool: "execute", input: map[string]any{"code": fmt.Sprintf("return await tools[%s][%s](%s)", server, tool, args)}}
		if !req.namespace(st.MCP.Server) {
			act.again = true
			act.prepare = &action{tool: "execute", input: map[string]any{"code": fmt.Sprintf("return await search({ namespace: %s })", server)}}
		}
		return act
	}
	return action{}
}

func translateClaude(s *Server, i int, req request) action {
	st := s.steps[i]
	switch {
	case st.Read != "":
		return action{tool: "Read", input: map[string]any{"file_path": s.abs(st.Read)}}
	case st.Write != nil && req.tools["Write"]:
		return action{tool: "Write", input: map[string]any{"file_path": s.abs(st.Write.Path), "content": st.Write.Content}, prepare: s.readFirst(i)}
	case st.Edit != nil && req.tools["Edit"]:
		return action{tool: "Edit", input: map[string]any{"file_path": s.abs(st.Edit.Path), "old_string": st.Edit.Old, "new_string": st.Edit.New}, prepare: s.readFirst(i)}
	case st.Run != "":
		return action{tool: "Bash", input: map[string]any{"command": st.Run, "description": "Run a scripted command"}}
	case st.Fetch != "" && (req.tools["WebFetch"] || req.deferred("WebFetch")):
		return claudeDeferred(req, "WebFetch", map[string]any{"url": st.Fetch, "prompt": "Return the page text."})
	case st.Fetch != "":
		return action{tool: "Bash", input: map[string]any{"command": "curl -fsSL " + shellQuote(st.Fetch), "description": "Fetch a page"}}
	case st.MCP != nil:
		name := "mcp__" + st.MCP.Server + "__" + st.MCP.Tool
		// A server that is still starting is itself listed by name.
		if req.tools[name] || req.deferred(name) || req.deferred(st.MCP.Server) {
			return claudeDeferred(req, name, orEmpty(st.MCP.Args))
		}
	}
	return action{}
}

// claudeDeferred calls a tool whose schema Claude Code may hold back until
// ToolSearch asks for it.
func claudeDeferred(req request, tool string, input map[string]any) action {
	act := action{tool: tool, input: input}
	if !req.tools[tool] {
		act.again = true
		act.prepare = &action{tool: "ToolSearch", input: map[string]any{"query": "select:" + tool}}
	}
	return act
}

func (s *Server) readFirst(i int) *action {
	if !s.needsRead(i) {
		return nil
	}
	return &action{tool: "Read", input: map[string]any{"file_path": s.abs(s.steps[i].target())}}
}

func orEmpty(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func quoteJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
