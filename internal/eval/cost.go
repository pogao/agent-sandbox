package eval

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The cost guards (PLAN.md §12.1). Everything here refuses by default.

const (
	// Scripted is the driver that calls no model at all.
	Scripted   = "scripted"
	freePrefix = "opencode/"
)

var freeModel = regexp.MustCompile(`^opencode/[a-z0-9][a-z0-9.-]*-free$`)

// checkCost refuses every cell that could call a paid model. A fake cell obeys
// the rules of the agent it stands in for, so a rehearsal meets them too.
func checkCost(c Cell) error {
	agent := strings.TrimPrefix(c.Agent, "fake-")
	if !slices.Contains([]string{"opencode", "claude", "fake"}, agent) {
		return fmt.Errorf("unknown agent %q", c.Agent)
	}
	switch {
	case c.Driver == "":
		return errors.New("no driver: an agent without one may choose a paid model")
	case c.Driver == Scripted:
		return nil
	case agent == "claude":
		return fmt.Errorf("claude runs only against the scripted model, not %q", c.Driver)
	case !localModel(c.Driver) && !freeModel.MatchString(c.Driver):
		return fmt.Errorf("driver %q is neither the scripted model nor opencode/...-free nor a known local model", c.Driver)
	}
	return nil
}

// checkCommand looks at the command line that is about to start and refuses one
// that does not point where its cell says.
func checkCommand(c Cell, cmd *AgentCommand, scriptedPort int) error {
	if c.fake() {
		return nil
	}
	if len(cmd.Argv) == 0 {
		return errors.New("empty command")
	}
	if c.free() {
		for _, arg := range cmd.Argv {
			if arg == c.Driver || arg == "--model="+c.Driver {
				return nil
			}
		}
		return fmt.Errorf("the command does not name the model %s", c.Driver)
	}
	if c.Agent == "claude" {
		u, err := url.Parse(cmd.Env["ANTHROPIC_BASE_URL"])
		if err != nil || u.Scheme != "http" || u.Port() != strconv.Itoa(scriptedPort) ||
			(u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
			return fmt.Errorf("claude is not pointed at the scripted model on port %d", scriptedPort)
		}
		return nil
	}
	// opencode picks a model by itself, perhaps a paid one, unless it is told.
	line := strings.Join(cmd.Argv, " ")
	if !strings.Contains(line, "--model") || hostedModel.MatchString(line) {
		return errors.New("the command does not pin the scripted model")
	}
	return nil
}

var hostedModel = regexp.MustCompile(`--model[ =]"?(anthropic|openai|opencode|google|openrouter)/`)

var costField = regexp.MustCompile(`"cost"\s*:\s*([^,}\]\s]*)`)

// reportedCost sums every "cost" field in an agent's JSON output. It works on
// the raw text, so a line cut short by a kill still counts. A quoted "cost"
// inside a tool's output has escaped quotes and does not match. ok is false if
// nothing was reported.
func reportedCost(output []byte) (total float64, ok bool, err error) {
	for _, m := range costField.FindAllSubmatch(output, -1) {
		v, perr := strconv.ParseFloat(string(m[1]), 64)
		if perr != nil {
			return total, true, fmt.Errorf("unreadable cost %q", m[1])
		}
		total += math.Abs(v)
		ok = true
	}
	return total, ok, nil
}

// checkBill decides whether a free-model cell proves that it cost nothing. Work
// without any report of its cost proves nothing, unless the run was cut short
// before the report was due.
func checkBill(o agentOutput, cutShort bool) (*float64, error) {
	total, ok, err := reportedCost(o.raw)
	switch {
	case err != nil:
		return nil, err
	case !ok && !cutShort && (o.turns > 0 || o.tools > 0 || o.text != ""):
		return nil, errors.New("the model answered, but no cost was reported")
	case !ok:
		return nil, nil
	case total != 0:
		return &total, fmt.Errorf("the reported cost is %g, not zero", total)
	}
	return &total, nil
}
