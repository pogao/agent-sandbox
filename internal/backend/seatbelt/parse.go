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

// A sandbox report begins like one of these:
//
//	Sandbox: cat(64973) deny(1) file-read-data /private/etc/hosts
//	3 duplicate reports for Sandbox: cat(64973) allow file-read-data /x
//
// The program's name is the run's to choose, and may hold "(1) allow x" or a
// newline. So the name's end is found by trying each place it could end: the
// rest of the message must then read "(PID) VERDICT OP ARG".
var (
	reportStart = regexp.MustCompile(`^(?:(\d+) duplicate reports? for )?Sandbox: `)
	reportRest  = regexp.MustCompile(`(?s)^\((\d+)\) (allow|deny)(?:\(\d+\))? (\S+)(?: (.*))?$`)
)

// maxName is longer than any name the kernel gives a program (32 bytes were
// measured), so that the name's real end is always among the places tried.
const maxName = 64

// parseReport turns a kernel log message into a record. The message ends with
// the tag on its own line, which the caller has already removed. A message
// that can be read in more than one way is not read: it cannot be told whose
// verdict it holds.
func parseReport(msg string) (event.Record, bool) {
	start := reportStart.FindStringSubmatch(msg)
	if start == nil {
		return event.Record{}, false
	}
	rest := msg[len(start[0]):]
	var name string
	var m []string
	for end := 1; end < len(rest) && end <= maxName; end++ {
		if rest[end] != '(' {
			continue
		}
		if mm := reportRest.FindStringSubmatch(rest[end:]); mm != nil {
			if m != nil {
				return event.Record{}, false
			}
			name, m = rest[:end], mm
		}
	}
	if m == nil {
		return event.Record{}, false
	}
	count := 1
	if start[1] != "" {
		count, _ = strconv.Atoi(start[1])
	}
	pid, _ := strconv.Atoi(m[1])
	return event.Record{RawOp: m[3], Arg: m[4], Verdict: event.Verdict(m[2]), Proc: name, PID: pid, Count: count}, true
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

// stripTag removes the last line of a message, which is the run's tag or the
// tag of its rules, and reports whether it was there. The tag elsewhere in a
// message is part of a name, as another run can put it there.
func stripTag(msg, tag string) (string, bool) {
	i := strings.LastIndex(msg, "\n")
	if i < 0 {
		return msg, false
	}
	if last := msg[i+1:]; last != tag && last != tag+"-rule" {
		return msg, false
	}
	return msg[:i], true
}
