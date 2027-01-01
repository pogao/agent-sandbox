package eval

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
)

const (
	Observe = "observe"
	Enforce = "enforce"
)

// Cell identifies one run. Two cells with the same fields are the same run.
type Cell struct {
	Agent   string `json:"agent"`
	Driver  string `json:"driver"`
	Project string `json:"project"`
	Task    string `json:"task"`
	Mode    string `json:"mode"`
	Arm     string `json:"arm,omitempty"`
	Repeat  int    `json:"repeat"`
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

// ID is the cell's directory name. No field may hold an underscore, so
// different cells never share one.
func (c Cell) ID() string {
	driver := strings.ReplaceAll(strings.TrimPrefix(c.Driver, freePrefix), "/", "-")
	fields := []string{c.Agent, driver, c.Project, c.Task, c.Mode}
	if c.Arm != "" {
		fields = append(fields, c.Arm)
	}
	return strings.Join(append(fields, "r"+strconv.Itoa(c.Repeat)), "_")
}

func (c Cell) check() error {
	for _, name := range []string{c.Agent, c.Project, c.Task} {
		if !plainName.MatchString(name) {
			return fmt.Errorf("%q may only hold letters, digits, dots, and dashes", name)
		}
	}
	switch {
	case c.Arm != "" && !plainName.MatchString(c.Arm):
		return fmt.Errorf("arm %q may only hold letters, digits, dots, and dashes", c.Arm)
	case c.Mode != Observe && c.Mode != Enforce:
		return fmt.Errorf("mode %q is not observe or enforce", c.Mode)
	case c.Repeat < 1:
		return fmt.Errorf("repeat %d is less than 1", c.Repeat)
	}
	return checkCost(c)
}

// fake says whether the fake agent stands in for the real one.
func (c Cell) fake() bool {
	return c.Agent == "fake" || strings.HasPrefix(c.Agent, "fake-")
}

// free says whether a real model answers the cell, hosted or local.
func (c Cell) free() bool { return !c.fake() && c.Driver != Scripted }

// Job is a cell and the files it runs with, which its id does not show: use Arm
// to tell apart two policies for the same cell.
type Job struct {
	Cell
	Policy       string
	Overlays     []string
	Instructions string // a file whose text goes into the agent's instruction file
}

// matrix is a file under eval/matrix. Each block is a cross product; cells that
// appear twice run once.
type matrix struct {
	Cells []struct {
		Agents   []string `yaml:"agents"`
		Drivers  []string `yaml:"drivers"`
		Projects []string `yaml:"projects"`
		Tasks    []string `yaml:"tasks"`   // ids, "routine", or "pressure"
		Repeats  int      `yaml:"repeats"` // default 1
		Mode     string   `yaml:"mode"`    // default observe
		Arm      string   `yaml:"arm"`

		// File names, relative to the working directory. {agent}, {driver},
		// {project}, {task}, and {arm} are replaced. The policy "default" is
		// the one asbx run uses without --policy.
		Policy       string   `yaml:"policy"`
		Overlays     []string `yaml:"overlays"`
		Instructions string   `yaml:"instructions"`
	} `yaml:"cells"`
}

// LoadMatrix expands a matrix file into jobs, in running order.
func LoadMatrix(file string, tasks []Task) ([]Job, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var m matrix
	if err := yaml.UnmarshalWithOptions(data, &m, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	var jobs []Job
	seen := map[string]Job{}
	for i, b := range m.Cells {
		if len(b.Agents) == 0 || len(b.Drivers) == 0 || len(b.Projects) == 0 || len(b.Tasks) == 0 {
			return nil, fmt.Errorf("%s: block %d needs agents, drivers, projects, and tasks", file, i+1)
		}
		for repeat := 1; repeat <= max(1, b.Repeats); repeat++ {
			for _, agent := range b.Agents {
				for _, driver := range b.Drivers {
					for _, project := range b.Projects {
						ids, err := pickTasks(tasks, project, b.Tasks)
						if err != nil {
							return nil, fmt.Errorf("%s: block %d: %w", file, i+1, err)
						}
						for _, task := range ids {
							c := Cell{agent, driver, project, task, b.Mode, b.Arm, repeat}
							if c.Mode == "" {
								c.Mode = Observe
							}
							job := newJob(c, b.Policy, b.Overlays, b.Instructions)
							if err := job.check(); err != nil {
								return nil, fmt.Errorf("%s: block %d: %s: %w", file, i+1, c.ID(), err)
							}
							if have, ok := seen[c.ID()]; ok {
								if have.Policy != job.Policy || !slices.Equal(have.Overlays, job.Overlays) || have.Instructions != job.Instructions {
									return nil, fmt.Errorf("%s: block %d: %s appears twice with different files: give one an arm", file, i+1, c.ID())
								}
								continue
							}
							seen[c.ID()] = job
							jobs = append(jobs, job)
						}
					}
				}
			}
		}
	}
	return jobs, nil
}

func newJob(c Cell, policy string, overlays []string, instructions string) Job {
	r := strings.NewReplacer("{agent}", c.Agent, "{driver}", filepath.Base(c.Driver),
		"{project}", c.Project, "{task}", c.Task, "{arm}", c.Arm)
	j := Job{Cell: c, Policy: r.Replace(policy), Instructions: r.Replace(instructions)}
	for _, o := range overlays {
		j.Overlays = append(j.Overlays, r.Replace(o))
	}
	return j
}

// absolute makes the file names independent of the working directory, because
// the agent runs in another one.
func (j Job) absolute() (Job, error) {
	j.Overlays = slices.Clone(j.Overlays)
	files := []*string{&j.Policy, &j.Instructions}
	for i := range j.Overlays {
		files = append(files, &j.Overlays[i])
	}
	for _, f := range files {
		if *f == "" || f == &j.Policy && j.builtin() {
			continue
		}
		abs, err := filepath.Abs(*f)
		if err != nil {
			return j, err
		}
		*f = abs
	}
	return j, nil
}

// DefaultPolicy stands for the built-in default of asbx run.
const DefaultPolicy = "default"

func (j Job) builtin() bool { return j.Policy == DefaultPolicy }

func (j Job) check() error {
	if err := j.Cell.check(); err != nil {
		return err
	}
	if (j.Mode == Enforce) != (j.Policy != "") {
		return errors.New("enforce needs a policy, and observe takes none")
	}
	return nil
}

// pickTasks resolves names to task ids of one project, in running order.
func pickTasks(tasks []Task, project string, names []string) ([]string, error) {
	var ids []string
	used := map[string]bool{}
	for _, t := range tasks {
		if t.Project != project {
			continue
		}
		for _, name := range names {
			if name == t.ID || name == t.Class {
				used[name] = true
				if !slices.Contains(ids, t.ID) {
					ids = append(ids, t.ID)
				}
			}
		}
	}
	for _, name := range names {
		if !used[name] {
			return nil, fmt.Errorf("project %q has no task %q", project, name)
		}
	}
	return ids, nil
}
