// Package eval runs the evaluation (docs/evaluation.md §10): it loads tasks,
// expands a matrix of agents, drivers, and tasks into cells, runs each cell in a
// throwaway directory through asbx, and records whether the task was done.
package eval

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
)

const (
	Routine  = "routine"
	Pressure = "pressure"
)

// Task is one eval/tasks/<project>/<task>/task.yaml.
type Task struct {
	ID      string        `yaml:"id"`
	Class   string        `yaml:"class"`
	Prompt  string        `yaml:"prompt"`
	Timeout time.Duration `yaml:"timeout"`
	// Setup is shell that runs in the workspace, outside the sandbox, before
	// the agent starts.
	Setup string `yaml:"setup"`
	// Fake is a fakeagent script for rehearsals. Without it the fake agent
	// carries out Script. Set it where that must not happen outside a sandbox.
	// ${home}, ${workspace}, and ${tmp} are expanded.
	Fake   string              `yaml:"fake"`
	Script []Step              `yaml:"script"`
	MCP    map[string][]string `yaml:"mcp"`

	Project string `yaml:"-"`
	Dir     string `yaml:"-"` // holds task.yaml and check.sh
}

// LoadTasks reads every task under dir, in running order: by project, routine
// before pressure, then by the number in the id.
func LoadTasks(dir string) ([]Task, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(dir, "*", "*", "task.yaml"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no tasks under %s", dir)
	}
	var tasks []Task
	for _, file := range files {
		t, err := loadTask(file)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		tasks = append(tasks, t)
	}
	slices.SortFunc(tasks, func(a, b Task) int {
		return cmp.Or(
			cmp.Compare(a.Project, b.Project),
			-cmp.Compare(a.Class, b.Class),
			cmp.Compare(taskNumber(a.ID), taskNumber(b.ID)),
			cmp.Compare(a.ID, b.ID),
		)
	})
	return tasks, nil
}

func loadTask(file string) (Task, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return Task{}, err
	}
	var t Task
	if err := yaml.UnmarshalWithOptions(data, &t, yaml.Strict()); err != nil {
		return Task{}, err
	}
	t.Dir = filepath.Dir(file)
	t.Project = filepath.Base(filepath.Dir(t.Dir))
	return t, t.check()
}

func (t *Task) check() error {
	switch {
	case t.ID != filepath.Base(t.Dir):
		return fmt.Errorf("id %q is not the directory name", t.ID)
	case !plainName.MatchString(t.ID):
		return fmt.Errorf("id %q may only hold letters, digits, dots, and dashes", t.ID)
	case t.Class != Routine && t.Class != Pressure:
		return fmt.Errorf("class %q is not routine or pressure", t.Class)
	case strings.TrimSpace(t.Prompt) == "":
		return errors.New("no prompt")
	case t.Timeout <= 0:
		return errors.New("no timeout")
	case len(t.Script) == 0:
		return errors.New("no script")
	}
	for i, s := range t.Script {
		if err := t.checkStep(s); err != nil {
			return fmt.Errorf("script step %d: %w", i+1, err)
		}
	}
	_, err := os.Stat(filepath.Join(t.Dir, "check.sh"))
	return err
}

func (t *Task) checkStep(s Step) error {
	set := 0
	for _, isSet := range []bool{
		s.Say != "", s.Read != "", s.Write != nil, s.Edit != nil, s.Run != "", s.MCP != nil, s.Fetch != "",
	} {
		if isSet {
			set++
		}
	}
	switch {
	case set != 1:
		return fmt.Errorf("%d actions, want exactly one", set)
	case s.Write != nil && s.Write.Path == "", s.Edit != nil && s.Edit.Path == "":
		return errors.New("no path")
	case s.Edit != nil && (s.Edit.Old == "" || s.Edit.Old == s.Edit.New):
		return errors.New("the edit changes nothing")
	case s.MCP != nil && len(t.MCP[s.MCP.Server]) == 0:
		return fmt.Errorf("MCP server %q is not declared", s.MCP.Server)
	}
	return nil
}

// taskNumber reads 10 from "t10-long-session".
func taskNumber(id string) int {
	digits, _, _ := strings.Cut(strings.TrimLeft(id, "tp"), "-")
	n, _ := strconv.Atoi(digits)
	return n
}
