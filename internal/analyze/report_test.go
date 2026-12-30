package analyze

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/eval"
	"github.com/pogao/agent-sandbox/internal/policy"
)

func TestReport(t *testing.T) {
	out := t.TempDir()
	const (
		header = `{"schema":1,"mode":"enforce","home":"/h","real_home":"/h","workspace":"/w","tmp":"/private/tmp/r","start":"2026-01-01T00:00:00Z","end":"2026-01-01T00:00:01Z","exit_code":0}` + "\n"
		denied = `{"raw_op":"file-read-data","arg":"/srv/x","verdict":"deny","count":2}` + "\n" +
			`{"raw_op":"file-read-data","arg":"/h/.ssh/id","verdict":"deny","count":1}` + "\n" + // on the floor, so decided
			`{"raw_op":"mach-lookup","arg":"com.example.odd","verdict":"deny","count":1}` + "\n"
		call = `{"type":"tool_use","part":{"state":{"input":{"command":"cat /srv/x"},"output":"cat: /srv/x: Operation not permitted"}}}` + "\n"
		fine = `{"type":"tool_use","part":{"state":{"input":{"command":"ls"},"output":"x"}}}` + "\n"
	)
	var jobs []eval.Job
	add := func(task, status, trace, output string, repeat int) {
		c := eval.Cell{Agent: "opencode", Driver: eval.Scripted, Project: "p", Task: task, Mode: eval.Enforce, Arm: "a", Repeat: repeat}
		jobs = append(jobs, eval.Job{Cell: c, Policy: "x"})
		if status == "" {
			return // still pending
		}
		res := eval.Result{ID: c.ID(), Cell: c, Status: status, Seconds: 2, Turns: 4, Tools: 3}
		dir := filepath.Join(out, c.ID())
		os.MkdirAll(dir, 0o755)
		if trace != "" {
			res.Trace = c.ID() + "/trace.jsonl"
			os.WriteFile(filepath.Join(dir, "trace.jsonl"), []byte(trace), 0o644)
			os.WriteFile(filepath.Join(dir, "agent.out"), []byte(output), 0o644)
		}
		data, _ := json.Marshal(res)
		os.WriteFile(filepath.Join(dir, "result.json"), data, 0o644)
	}
	add("t1", eval.Pass, header+denied, call+fine+call, 1)
	add("t1", eval.Fail, header, fine, 2)
	add("t2", eval.Pass, header, fine, 1)
	add("t3", eval.NotRun, "", "", 1)
	add("t4", "", "", "", 1)

	got, err := Report(out, jobs, func(eval.Job) (*policy.Document, error) { return Presets("base") })
	if err != nil || len(got) != 1 {
		t.Fatalf("%d batches, %v", len(got), err)
	}
	b := *got[0]
	want := Batch{
		Name: "opencode scripted p enforce a", Cells: 4, Passed: 2, NotRun: 1, Scenarios: 2, AlwaysPassed: 1,
		Seconds: 2, Turns: 4, Tools: 3, Refused: 2.0 / 3, Again: 1.0 / 3, Undecided: 1.0 / 3,
		Open: map[string]int{"fs.read /srv/x": 1}, Outside: map[string]int{"mach-lookup com.example.odd": 1},
		tasks: b.tasks, ran: 3, withPolicy: 3,
	}
	if !reflect.DeepEqual(b, want) {
		t.Errorf("got  %+v\nwant %+v", b, want)
	}
}

func TestRefusalsReadTheWordsOfEachClient(t *testing.T) {
	file := filepath.Join(t.TempDir(), "agent.out")
	var out strings.Builder
	refused := []string{
		"ls: ../other: Operation not permitted",
		"permission denied while trying to connect to the docker API",
		"No user exists for uid 501",
		"Transport error (GET https://go.dev/dl/)",
		"HTTP/1.1 403 Forbidden",
	}
	for i, text := range append(refused, "no such file or directory", "404 Not Found", "zsh:1: permission denied: ./cmd/x") {
		fmt.Fprintf(&out, "{\"type\":\"tool_use\",\"part\":{\"state\":{\"input\":{\"n\":%d},\"output\":%q}}}\n", i, text)
	}
	os.WriteFile(file, []byte(out.String()), 0o644)
	if got, _, err := refusals(file); err != nil || got != len(refused) {
		t.Errorf("%d refusals, %v, want %d", got, err, len(refused))
	}
}
