// Package ledger stores the exception ledger (docs/evaluation.md §10.4): one
// JSON line for every change that widens a policy, a preset, the baseline, or
// the sensitive list after its first draft.
package ledger

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
)

// Entry is one accepted exception.
type Entry struct {
	Date   string `json:"date"` // YYYY-MM-DD
	Task   string `json:"task"`
	Round  int    `json:"round"`
	Author string `json:"author"` // implementer, w1, w3, accept-all, accept-needed, ...

	Denied []string `json:"denied"` // "kind target", as in "fs.read /etc/hosts"
	Added  []string `json:"added"`  // "section text", as in "filesystem.read /etc/hosts"
	Where  string   `json:"where"`  // the file or list that changed

	Kind   string `json:"kind"`
	Needed string `json:"needed"` // yes, no, not tested
	// Reach is how many tasks' traces need the rule; -1 if not computed.
	Reach     int    `json:"reach"`
	OtherWays string `json:"other_ways"` // always a judgment
	Note      string `json:"note,omitempty"`
}

// The kinds of exception.
const (
	KindPreset   = "preset"   // belongs in a preset
	KindProject  = "project"  // specific to the project
	KindOneTask  = "one-task" // needed by one task only
	KindNoise    = "noise"    // the task passed without it
	KindWidening = "widening" // broadens an existing rule or trips lint
)

var (
	kinds  = []string{KindPreset, KindProject, KindOneTask, KindNoise, KindWidening}
	needed = []string{"yes", "no", "not tested"}
)

// Check reports what is missing or malformed.
func (e Entry) Check() error {
	switch {
	case e.Date == "" || e.Task == "" || e.Author == "" || e.Where == "":
		return errors.New("date, task, author, and where are required")
	case len(e.Added) == 0:
		return errors.New("added is empty")
	case !slices.Contains(kinds, e.Kind):
		return fmt.Errorf("kind %q is not one of %v", e.Kind, kinds)
	case !slices.Contains(needed, e.Needed):
		return fmt.Errorf("needed %q is not one of %v", e.Needed, needed)
	}
	return nil
}

// Read loads every entry and checks it.
func Read(r io.Reader) ([]Entry, error) {
	var out []Entry
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for line := 1; sc.Scan(); line++ {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("ledger line %d: %w", line, err)
		}
		if err := e.Check(); err != nil {
			return nil, fmt.Errorf("ledger line %d: %w", line, err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// Append adds one entry to a ledger file.
func Append(path string, e Entry) error {
	if err := e.Check(); err != nil {
		return err
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return errors.Join(err, f.Close())
}
