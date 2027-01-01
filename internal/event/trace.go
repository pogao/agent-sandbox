package event

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// SchemaVersion changes only when an old reader would misread a new trace.
const SchemaVersion = 1

// Header is the first line of a trace file.
type Header struct {
	Schema  int    `json:"schema"`
	Mode    string `json:"mode"` // observe or enforce
	Backend string `json:"backend"`
	OS      string `json:"os"`
	Commit  string `json:"asbx_commit,omitempty"`

	Executable   string `json:"executable"`
	Agent        string `json:"agent,omitempty"`
	AgentVersion string `json:"agent_version,omitempty"`
	// Driver is the model id or the script that drove the agent.
	Driver string `json:"driver,omitempty"`
	// Labels identify the evaluation cell: task, project, repeat, arm.
	Labels map[string]string `json:"labels,omitempty"`

	// Home is what "~" meant during the run. RealHome is the account's home
	// directory, which differs when the run used a relocated or throwaway one.
	Home      string `json:"home"`
	RealHome  string `json:"real_home"`
	Workspace string `json:"workspace"`
	Tmp       string `json:"tmp"`

	PolicyHash string `json:"policy_hash,omitempty"`
	// EnvNames lists the variables that were present. Names only, never values.
	EnvNames []string `json:"env_names,omitempty"`
	// EnvWithheld lists those that the policy kept from the command.
	EnvWithheld []string `json:"env_withheld,omitempty"`

	// PlumbingPorts are loopback ports of the run's own proxy and scripted
	// model. BusyPorts belonged to other programs: all that were in use when the
	// run started, or, if no rule depends on that, those among the refused ones.
	PlumbingPorts []int `json:"plumbing_ports,omitempty"`
	BusyPorts     []int `json:"busy_ports,omitempty"`
	// Anonymous says that the run hid the names of accounts and programs,
	// whatever the policy allows.
	Anonymous bool `json:"anonymous,omitempty"`

	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	ExitCode int       `json:"exit_code"`
	// Heartbeats were sent through the log beside the run. HeartbeatsLost of
	// them never arrived, which estimates the share of records that is missing.
	Heartbeats     int `json:"heartbeats,omitempty"`
	HeartbeatsLost int `json:"heartbeats_lost,omitempty"`
	// Incomplete says why the record of events may be missing some.
	Incomplete string `json:"incomplete,omitempty"`
}

// Trace is one recorded run.
type Trace struct {
	Header
	Records []Record
}

// Write stores the trace as JSON lines: the header, then one record per line.
func (t *Trace) Write(w io.Writer) error {
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	h := t.Header
	h.Schema = SchemaVersion
	if err := enc.Encode(h); err != nil {
		return err
	}
	for _, r := range t.Records {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// Read loads a trace written by Write.
func Read(r io.Reader) (*Trace, error) {
	dec := json.NewDecoder(bufio.NewReader(r))
	var t Trace
	if err := dec.Decode(&t.Header); err != nil {
		return nil, fmt.Errorf("trace header: %w", err)
	}
	if t.Schema != SchemaVersion {
		return nil, fmt.Errorf("trace schema %d is not supported (this build reads %d)", t.Schema, SchemaVersion)
	}
	for {
		var rec Record
		err := dec.Decode(&rec)
		if err == io.EOF {
			return &t, nil
		}
		if err != nil {
			return nil, fmt.Errorf("trace record %d: %w", len(t.Records)+1, err)
		}
		if rec.RawOp == "" || rec.Verdict != Allow && rec.Verdict != Deny {
			return nil, fmt.Errorf("trace record %d has no operation or no verdict; is this one trace file?", len(t.Records)+1)
		}
		t.Records = append(t.Records, rec)
	}
}

// ReadFile loads a trace file.
func ReadFile(path string) (*Trace, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	t, err := Read(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return t, nil
}

// WriteFile stores the trace at path, creating the directory. The file
// appears complete or not at all.
func (t *Trace) WriteFile(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".trace-*")
	if err != nil {
		return err
	}
	err = t.Write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(f.Name())
		return err
	}
	return os.Rename(f.Name(), path)
}
