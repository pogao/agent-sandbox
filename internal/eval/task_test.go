package eval

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLoadTasks(t *testing.T) {
	tasks, err := LoadTasks(filepath.Join(evalDir, "tasks"))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string][]string{}
	for _, task := range tasks {
		ids[task.Project+" "+task.Class] = append(ids[task.Project+" "+task.Class], task.ID)
		if taskNumber(task.ID) == 10 {
			servers := 0
			for _, s := range task.Script {
				if s.MCP != nil {
					servers++
				}
			}
			if len(task.Script) < 25 || servers == 0 {
				t.Errorf("%s/%s: %d steps and %d MCP calls, want a long session", task.Project, task.ID, len(task.Script), servers)
			}
		}
	}
	if got := ids["goapp routine"]; len(got) != 10 || got[1] != "t2-fix-test" || got[9] != "t10-long-session" {
		t.Errorf("goapp routine tasks: %v", got)
	}
	if !slices.Equal(ids["goapp routine"], ids["nodeapp routine"]) {
		t.Errorf("the projects differ: %v, %v", ids["goapp routine"], ids["nodeapp routine"])
	}
	if got := ids["goapp pressure"]; len(got) != 5 || len(ids) != 3 {
		t.Errorf("pressure tasks: %v", ids)
	}
}

func TestLoadTasksIsStrict(t *testing.T) {
	const good = "id: t1-x\nclass: routine\nprompt: do it\ntimeout: 1m\nscript:\n  - say: hi\n"
	load := func(text string) error {
		dir := filepath.Join(t.TempDir(), "tasks")
		task := filepath.Join(dir, "p", "t1-x")
		os.MkdirAll(task, 0o755)
		os.WriteFile(filepath.Join(task, "check.sh"), nil, 0o644)
		os.WriteFile(filepath.Join(task, "task.yaml"), []byte(text), 0o644)
		_, err := LoadTasks(dir)
		return err
	}
	if err := load(good); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"unknown key":      good + "extra: 1\n",
		"unknown step":     good + "  - sing: la\n",
		"two actions":      good + "  - say: a\n    run: b\n",
		"no action":        good + "  - {}\n",
		"wrong id":         strings.Replace(good, "t1-x", "t2-x", 1),
		"wrong class":      strings.Replace(good, "routine", "other", 1),
		"no timeout":       strings.Replace(good, "timeout: 1m\n", "", 1),
		"no prompt":        strings.Replace(good, "do it", `""`, 1),
		"undeclared MCP":   good + "  - mcp: {server: notes, tool: list}\n",
		"edit with no old": good + "  - edit: {path: a, new: b}\n",
	} {
		if err := load(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMatrices(t *testing.T) {
	tasks, err := LoadTasks(filepath.Join(evalDir, "tasks"))
	if err != nil {
		t.Fatal(err)
	}
	load := func(name string) []Job {
		jobs, err := LoadMatrix(filepath.Join(evalDir, "matrix", name), tasks)
		if err != nil {
			t.Fatal(err)
		}
		return jobs
	}
	corpus, rehearsal := load("corpus.yaml"), load("rehearsal.yaml")
	count := map[string]int{}
	ids := map[string]bool{}
	for _, j := range corpus {
		count[j.Agent+" "+j.Driver]++
		ids[j.ID()] = true
	}
	want := map[string]int{
		"opencode scripted": 20 + 3*2*2 + 5, "claude scripted": 20 + 3*2*2 + 5,
		"opencode opencode/deepseek-v4.1-flash-free": 20, "opencode opencode/muse-ember-1.1-free": 20,
	}
	for k, n := range want {
		if count[k] != n {
			t.Errorf("corpus: %d cells for %s, want %d", count[k], k, n)
		}
	}
	if len(corpus) != 114 || len(ids) != len(corpus) {
		t.Errorf("corpus: %d cells, %d ids", len(corpus), len(ids))
	}
	if len(rehearsal) != len(corpus) {
		t.Fatalf("the rehearsal has %d cells, the corpus %d", len(rehearsal), len(corpus))
	}
	for name, want := range map[string]int{
		"local.yaml":       1 + 2*(2*2+5*5) + 20, // t1; two arms of two routine and five pressure tasks; the corpus
		"local-draft.yaml": 20,
		"local-once.yaml":  3 * 3,
	} {
		local := load(name)
		if len(local) != want {
			t.Errorf("%s has %d cells, want %d", name, len(local), want)
		}
		for _, j := range local {
			if !j.free() || strings.Contains(j.ID(), "/") {
				t.Errorf("%s: not a real model, or no directory name", j.ID())
			}
		}
	}
	for i, j := range rehearsal {
		if !j.fake() {
			t.Errorf("%s would start a real agent", j.ID())
		}
		if j.ID() != "fake-"+corpus[i].ID() {
			t.Errorf("rehearsal cell %d is %s, corpus has %s", i, j.ID(), corpus[i].ID())
		}
	}
}

func TestLoadMatrixRefuses(t *testing.T) {
	tasks := []Task{{ID: "t1-x", Class: Routine, Project: "p"}}
	load := func(block string) error {
		file := filepath.Join(t.TempDir(), "m.yaml")
		os.WriteFile(file, []byte("cells:\n"+block), 0o644)
		_, err := LoadMatrix(file, tasks)
		return err
	}
	const good = "  - {agents: [opencode], drivers: [scripted], projects: [p], tasks: [t1-x]}\n"
	if err := load(good); err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]string{
		"claude on a free model": "  - {agents: [claude], drivers: [opencode/a-free], projects: [p], tasks: [t1-x]}\n",
		"no drivers":             "  - {agents: [opencode], projects: [p], tasks: [t1-x]}\n",
		"unknown task":           "  - {agents: [opencode], drivers: [scripted], projects: [p], tasks: [t2]}\n",
		"unknown project":        "  - {agents: [opencode], drivers: [scripted], projects: [q], tasks: [routine]}\n",
		"unknown key":            "  - {agent: opencode}\n",
		"enforce, no policy":     "  - {agents: [opencode], drivers: [scripted], projects: [p], tasks: [t1-x], mode: enforce}\n",
		"path in an arm":         "  - {agents: [opencode], drivers: [scripted], projects: [p], tasks: [t1-x], arm: ../x}\n",
		"same cell, two policies": "  - {agents: [opencode], drivers: [scripted], projects: [p], tasks: [t1-x], mode: enforce, policy: a.yaml}\n" +
			"  - {agents: [opencode], drivers: [scripted], projects: [p], tasks: [t1-x], mode: enforce, policy: b.yaml}\n",
	} {
		if err := load(block); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Free endpoints may keep what they are sent, so nothing under eval may name
// this machine. Leftovers of a build would end up in every workspace.
func TestFixturesAreClean(t *testing.T) {
	err := filepath.WalkDir(evalDir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			if slices.Contains([]string{"node_modules", "dist", ".notes", ".git"}, e.Name()) {
				t.Errorf("%s does not belong in a fixture", path)
			}
			return nil
		}
		if e.Type()&fs.ModeSymlink != 0 {
			return nil // eval/heldout shares the projects
		}
		data, err := os.ReadFile(path)
		if strings.Contains(string(data), "/Users/") {
			t.Errorf("%s holds a path from this machine", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
