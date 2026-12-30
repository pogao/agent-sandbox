package eval

import (
	"errors"
	"io"
)

// TEMPORARY SEAM. internal/agents and internal/scriptedmodel are built in
// another lane. When they land, replace everything below this comment with
//
//	type (
//		AgentDriver  = agents.Driver
//		AgentRun     = agents.Run
//		AgentCommand = agents.Command
//		Step         = scriptedmodel.Step
//		WriteStep    = scriptedmodel.WriteStep
//		EditStep     = scriptedmodel.EditStep
//		MCPStep      = scriptedmodel.MCPStep
//	)
//
//	var prepare = agents.Prepare
//
//	var startModel = func(steps []Step, workspace string, log io.Writer) (modelServer, error) {
//		return scriptedmodel.Start(steps, workspace, log)
//	}
//
//	type modelServer interface { Port() int; Done() bool; Close() error }

type AgentDriver struct {
	Model        string
	ScriptedPort int
}

type AgentRun struct {
	Agent                 string
	Driver                AgentDriver
	Home, Workspace, Tmp  string
	Prompt                string
	MCP                   map[string][]string
	Instructions          string
	FakeAgent, FakeScript string // paths: the binary, and a script file for it
}

type AgentCommand struct {
	Argv []string
	Env  map[string]string
}

// Step is one neutral step of a task script. Exactly one field is set.
type Step struct {
	Say   string     `yaml:"say"`
	Read  string     `yaml:"read"`
	Write *WriteStep `yaml:"write"`
	Edit  *EditStep  `yaml:"edit"`
	Run   string     `yaml:"run"`
	MCP   *MCPStep   `yaml:"mcp"`
	Fetch string     `yaml:"fetch"`
}

type WriteStep struct {
	Path    string `yaml:"path"`
	Content string `yaml:"content"`
}

type EditStep struct {
	Path string `yaml:"path"`
	Old  string `yaml:"old"`
	New  string `yaml:"new"`
}

type MCPStep struct {
	Server string         `yaml:"server"`
	Tool   string         `yaml:"tool"`
	Args   map[string]any `yaml:"args"`
}

type modelServer interface {
	Port() int
	Done() bool
	Close() error
}

var prepare = func(r AgentRun) (*AgentCommand, error) {
	if r.Agent != "fake" {
		return nil, errors.New("only the fake agent is wired in this build (see internal/eval/seam.go)")
	}
	return &AgentCommand{Argv: []string{r.FakeAgent, r.FakeScript}}, nil
}

var startModel = func(steps []Step, workspace string, log io.Writer) (modelServer, error) {
	return nil, errors.New("the scripted model is not wired in this build (see internal/eval/seam.go)")
}
