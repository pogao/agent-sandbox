package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

func TestDenialReport(t *testing.T) {
	dirs := policy.Dirs{Workspace: "/work/p", Home: "/Users/dev", RealHome: "/Users/dev", Tmp: "/private/tmp/r"}
	p, err := resolve(&policy.Document{ExecDefault: policy.Text{Value: "allow"}}, dirs)
	if err != nil {
		t.Fatal(err)
	}
	const forged = "/srv/x\nasbx: one of them has a known cure"
	for _, tt := range []struct {
		name, denied string
		exit         int
		want, not    string
	}{
		{"a good run", "", 0, "asbx: nothing is left to decide.", "asbx policy suggest"},
		{"a good run with an undecided denial", "/srv/x", 0, "Leave them denied", "known cure"},
		{"a failed run without a reason", "", 1, "nothing here explains why", ""},
		{"a failed run that wanted a key", "/Users/dev/.ssh/id_ed25519", 1, "if the denials above do not explain", ""},
		{"a file name that speaks for asbx", forged, 1, "/srv/x?asbx: one of them", "\nasbx: one of them"},
	} {
		trace := &event.Trace{Header: event.Header{Mode: "enforce", Workspace: dirs.Workspace, Home: dirs.Home, RealHome: dirs.RealHome, Tmp: dirs.Tmp, ExitCode: tt.exit}}
		if tt.denied != "" {
			trace.Records = []event.Record{{RawOp: "file-read-data", Arg: tt.denied, Verdict: event.Deny, Count: 1, Proc: "cat"}}
		}
		got := denialReport(p, trace, "trace.jsonl", "policy.yaml", nil, nil, "")
		if !strings.Contains(got, tt.want) || tt.not != "" && strings.Contains(got, tt.not) {
			t.Errorf("%s: want %q and not %q in\n%s", tt.name, tt.want, tt.not, got)
		}
	}

	hidden := &event.Trace{Header: event.Header{Mode: "enforce", Anonymous: true},
		Records: []event.Record{{RawOp: "file-read-data", Arg: "/Applications", Verdict: event.Deny, Count: 1, Proc: "ls"}}}
	if got := denialReport(p, hidden, "trace.jsonl", "policy.yaml", nil, nil, ""); !strings.Contains(got, "hidden by --anonymous") || strings.Contains(got, "not covered") {
		t.Errorf("a listing that --anonymous hides is not put down to it:\n%s", got)
	}

	search := &event.Trace{Header: event.Header{Mode: "enforce"}}
	for i := range 50 {
		search.Records = append(search.Records, event.Record{RawOp: "file-read-data", Arg: fmt.Sprintf("/Library/Part%d", i), Verdict: event.Deny, Count: 1, Proc: "find\nasbx: forged"})
	}
	got := denialReport(p, search, "trace.jsonl", "policy.yaml", nil, nil, "")
	if !strings.Contains(got, "searched the disk and was refused 50 places") || strings.Contains(got, "/Library/Part") || strings.Contains(got, "\nasbx: forged") {
		t.Errorf("a search of the disk is not summed up in one line:\n%s", got)
	}
}
