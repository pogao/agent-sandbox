// Package backend is the platform-neutral boundary between asbx and whatever
// enforces a policy on this operating system.
package backend

import (
	"context"
	"os"
	"time"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// Mode says how much a run may do.
type Mode string

const (
	// Observe allows and reports everything except writes outside the listed
	// directories, the sensitive list, and network that bypasses the proxy.
	Observe Mode = "observe"
	// Enforce denies everything the policy does not allow.
	Enforce Mode = "enforce"
)

// Spec is one run.
type Spec struct {
	Mode Mode
	Argv []string // Argv[0] is an absolute path
	Dir  string
	Env  []string

	// Policy decides in enforce mode. In observe mode only its directories,
	// floor, and pinned paths are used.
	Policy *policy.Policy
	// AllowWrite lists the directories observe mode may write to.
	AllowWrite []string
	// DenyRead lists directories observe mode hides, such as the account's
	// real home when the run has a relocated one.
	DenyRead []string
	// PlumbingPorts are loopback ports always reachable: the proxy, and the
	// scripted model when there is one.
	PlumbingPorts []int
	// Anonymous hides the name of the account and what is installed.
	Anonymous bool
	// BusyPorts are loopback ports other programs already listen on. The run
	// must not reach them through a rule for "ports the run opened".
	BusyPorts []int
	// ReportAllows records allowed operations in enforce mode too.
	ReportAllows bool
	// ReportActions records the allowed operations that change something,
	// start a program, or listen or connect on this machine.
	ReportActions bool
	// Report, if set, receives each report of the kernel as it arrives, in
	// order, with the kernel's time. It must not block.
	Report func(at time.Time, r event.Record)
	// Signals, if set, carries the signals sent to asbx for the whole run: a
	// signal before the command starts stops the run, one while it runs goes
	// to the command. Without it, the backend listens while the command runs.
	Signals <-chan os.Signal

	Stdin          *os.File
	Stdout, Stderr *os.File
}

// Result is what a run did.
type Result struct {
	OS         string // name and version
	ExitCode   int
	Records    []event.Record
	Start, End time.Time
	// Heartbeats were logged beside the run, and HeartbeatsLost never arrived.
	// Their ratio estimates the share of Records that is missing.
	Heartbeats, HeartbeatsLost int
	// Incomplete says why Records may be missing something.
	Incomplete string
	// Foreign counts reports of other runs that held this run's tag inside
	// a name. They are not in Records.
	Foreign int
}

// Backend runs commands under a policy.
type Backend interface {
	Name() string
	// Available reports why the backend cannot run here, or nil.
	Available() error
	Run(ctx context.Context, s Spec) (*Result, error)
}
