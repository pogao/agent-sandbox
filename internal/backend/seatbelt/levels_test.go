package seatbelt

import (
	"regexp"
	"strings"
	"testing"
)

const levelsPolicy = `version: 0
extends: [base]
filesystem:
  read: ["~/.gitconfig", "/opt/*/lib/**"]
  write: ["${workspace}/**"]
  deny: ["${workspace}/secret (1)/**"]
exec: {default: deny, allow: ["/usr/bin/**"], deny: ["/usr/bin/id"]}
network:
  allow: ["example.com", "localhost:*", "localhost:8080", "unix:/private/tmp/s.sock"]
  deny: ["localhost:9000"]
platform:
  macos: {mach_lookup: [com.example.service]}
`

const withReport = ` (with report) (with message "TAG")`

// At the level "all", the profile is the default one with every allow
// withReport, as --report-allows has always made it. At "actions", only the
// allows of actions are withReport, and each operation is allowed and denied by
// the same rules, in the same order, as without reports.
func TestCompileLevels(t *testing.T) {
	o := Options{Tag: "TAG", PlumbingPorts: []int{50000}, BusyPorts: []int{1234, 5000}}
	plain := compile(t, levelsPolicy, o)
	o.ReportAllows = true
	all := compile(t, levelsPolicy, o)
	o.ReportAllows, o.ReportActions = false, true
	actions := compile(t, levelsPolicy, o)
	o.ReportAllows = true
	if both := compile(t, levelsPolicy, o); both != all {
		t.Error("with both, the profile is not that of all")
	}
	golden(t, "enforce-actions.sb", actions)

	if got := strings.ReplaceAll(all, withReport, ""); got != plain {
		t.Errorf("all is the default profile with something else changed than reports:\n%s", all)
	}
	if !strings.Contains(all, "(allow mach-lookup"+withReport) || !strings.Contains(all, "(allow file-read-data file-read-xattr file-map-executable"+` (literal "/Users/dev/.gitconfig")`+withReport) {
		t.Error("all does not report reads and services")
	}

	allow := regexp.MustCompile(`^\(allow ([a-z][\w*-]*(?: [a-z][\w*-]*)*) (\(.*\))\)$`)
	var merged []string
	lines := strings.Split(actions, "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		loud := strings.Contains(line, withReport)
		bare := strings.Replace(line, withReport, "", 1)
		if m := allow.FindStringSubmatch(bare); m != nil {
			for _, op := range strings.Fields(m[1]) {
				if action(op) != loud {
					t.Errorf("%s is reported=%v: %s", op, loud, line)
				}
			}
			// A rule split in two comes back together.
			if i+1 < len(lines) && strings.Contains(lines[i+1], withReport) && !loud {
				if n := allow.FindStringSubmatch(strings.Replace(lines[i+1], withReport, "", 1)); n != nil && n[2] == m[2] {
					merged = append(merged, "(allow "+m[1]+" "+n[1]+" "+m[2]+")")
					for _, op := range strings.Fields(n[1]) {
						if !action(op) {
							t.Errorf("%s is withReport: %s", op, lines[i+1])
						}
					}
					i++
					continue
				}
			}
		}
		merged = append(merged, bare)
	}
	if got := strings.Join(merged, "\n"); got != plain {
		t.Errorf("at actions, the rules differ from the default profile's:\n%s", got)
	}
	for _, want := range []string{
		`(allow file-write* (subpath "/work/my \"app\"")` + withReport + ")",
		`(allow process-exec* (subpath "/usr/bin")` + withReport + ")",
		`(allow network-bind network-inbound (local tcp "localhost:8080")` + withReport + ")",
		`(allow network-outbound (remote tcp "localhost:*")` + withReport + ")",
		`(allow network-outbound network-bind network-inbound (literal "/private/tmp/s.sock")` + withReport + ")",
		`(allow file-read-data file-read-xattr file-map-executable (literal "/Users/dev/.gitconfig"))` + "\n",
		"(allow mach-lookup\n",
		`(allow mach-lookup (global-name "com.example.service"))` + "\n",
	} {
		if !strings.Contains(actions, want) {
			t.Errorf("at actions, the profile lacks %s", want)
		}
	}
}
