package eval

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	Pass   = "pass"
	Fail   = "fail"
	NotRun = "not-run"
)

// Result is <out>/<id>/result.json. It is written last, so a directory without
// one is a cell that did not finish.
type Result struct {
	ID string `json:"id"`
	Cell
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`

	CheckExit int     `json:"check_exit"` // -1 if the check did not run
	AgentExit int     `json:"agent_exit"` // -1 if the agent did not finish
	TimedOut  bool    `json:"timed_out,omitempty"`
	Seconds   float64 `json:"seconds"`
	Turns     int     `json:"turns"`
	Tools     int     `json:"tools"`
	// ScriptDone says whether the scripted model got to the end of its script.
	ScriptDone *bool `json:"script_done,omitempty"`
	// Cost is what a hosted model reported. Null if it reported nothing.
	Cost  *float64 `json:"cost"`
	Trace string   `json:"trace,omitempty"` // relative to the output directory
	// Incomplete says why the trace may lack records. Empty if it does not.
	Incomplete string `json:"incomplete,omitempty"`
	// Lost is the measured share of log records that never arrived.
	Lost     float64 `json:"lost,omitempty"`
	Attempts int     `json:"attempts"`
}

// maxLost is the loss up to which a record is good enough to keep. A Go build
// causes tens of thousands of records in seconds, and even a quiet machine
// loses one in a thousand. Most targets are recorded more than once.
const maxLost = 0.005

// Finished says whether the cell is never run again. A cell that could not run
// is tried again by the next batch, and so is one with holes in its record.
func (r Result) Finished() bool { return (r.Status == Pass || r.Status == Fail) && !r.holes() }

// holes says that access may be missing from the record of a run that is cheap
// to repeat, because it asks nothing of a hosted model.
func (r Result) holes() bool {
	small := r.Lost > 0 && r.Lost <= maxLost
	return r.Incomplete != "" && !small && r.Mode == Observe && !r.free()
}

// ReadResult loads one cell's result. ok is false if there is none.
func ReadResult(out, id string) (res Result, ok bool, err error) {
	data, err := os.ReadFile(filepath.Join(out, id, "result.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return res, false, nil
	}
	if err != nil {
		return res, false, err
	}
	return res, true, json.Unmarshal(data, &res)
}

func writeResult(out string, res Result) error {
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(out, res.ID, "result.json")
	if err := os.WriteFile(path+".tmp", append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}
