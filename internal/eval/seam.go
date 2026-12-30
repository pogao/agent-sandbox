package eval

import (
	"io"

	"github.com/pogao/agent-sandbox/internal/agents"
	"github.com/pogao/agent-sandbox/internal/scriptedmodel"
)

type (
	AgentDriver  = agents.Driver
	AgentRun     = agents.Run
	AgentCommand = agents.Command
	Step         = scriptedmodel.Step
	WriteStep    = scriptedmodel.WriteStep
	EditStep     = scriptedmodel.EditStep
	MCPStep      = scriptedmodel.MCPStep
)

const (
	LocalModel = agents.LocalModel
	localPort  = agents.LocalPort
)

type modelServer interface {
	Port() int
	Done() bool
	Close() error
}

// Variables, so that tests can stand in for the agents.
var (
	prepare    = agents.Prepare
	startModel = func(steps []Step, workspace string, log io.Writer) (modelServer, error) {
		return scriptedmodel.Start(steps, workspace, log)
	}
)
