// Package seatbelt runs commands under macOS Seatbelt. Everything except the
// launcher is pure and builds on every platform, so the compiler and the log
// parser are tested without a sandbox.
package seatbelt

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
)

// logLine matches the first line of a sandbox report:
//
//	Sandbox: cat(64973) deny(1) file-read-data /private/etc/hosts
//	3 duplicate reports for Sandbox: cat(64973) allow file-read-data /x
var logLine = regexp.MustCompile(`(?s)^(?:(\d+) duplicate reports? for )?Sandbox: (.+?)\((\d+)\) (allow|deny)(?:\(\d+\))? (\S+)(?: (.*))?$`)

// parseReport turns a kernel log message into a record. The message ends with
// the tag on its own line, which the caller has already removed.
func parseReport(msg string) (event.Record, bool) {
	m := logLine.FindStringSubmatch(msg)
	if m == nil {
		return event.Record{}, false
	}
	count := 1
	if m[1] != "" {
		count, _ = strconv.Atoi(m[1])
	}
	pid, _ := strconv.Atoi(m[3])
	return event.Record{RawOp: m[5], Arg: m[6], Verdict: event.Verdict(m[4]), Proc: m[2], PID: pid, Count: count}, true
}

// aggregator merges repeated reports while they arrive.
type aggregator struct {
	index   map[event.Record]int
	records []event.Record
}

func (a *aggregator) add(r event.Record) {
	if a.index == nil {
		a.index = map[event.Record]int{}
	}
	key := r
	key.PID, key.Count = 0, 0
	if i, ok := a.index[key]; ok {
		a.records[i].Count += r.Count
		return
	}
	a.index[key] = len(a.records)
	a.records = append(a.records, r)
}

// stripTag removes the last line of a message, which holds the run's tag and
// perhaps a suffix, and reports whether it was there.
func stripTag(msg, tag string) (string, bool) {
	i := strings.LastIndex(msg, "\n"+tag)
	if i < 0 {
		return msg, false
	}
	return msg[:i], true
}
