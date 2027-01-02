package seatbelt

import (
	"strings"
	"testing"
)

const watchPolicy = `version: 0
extends: [base]
filesystem:
  read: ["/opt/tools/**"]
  write: ["${workspace}/**", "/private/var/elsewhere/**"]
  watch_write: ["${workspace}/**/Makefile", "${workspace}/**/.github/workflows/**"]
`

// Every allow of writes that can meet a watched path is followed by the same
// allow, narrowed to the watched paths outside .git and node_modules, with a
// report; reads, and writes that cannot meet one, get nothing. At every level.
func TestCompileWatch(t *testing.T) {
	for _, o := range []Options{{Tag: "TAG"}, {Tag: "TAG", ReportActions: true}, {Tag: "TAG", ReportAllows: true}} {
		p := compile(t, watchPolicy, o)
		var companions []string
		lines := strings.Split(p, "\n")
		for i, line := range lines {
			if !strings.Contains(line, "(require-all") {
				continue
			}
			companions = append(companions, line)
			if !strings.HasPrefix(line, `(allow file-write* (require-all (require-any (subpath "/work/my \"app\"")) (require-any (regex `) ||
				!strings.HasSuffix(line, `(require-not (regex "/\\.git/")) (require-not (regex "/node_modules/"))) (with report) (with message "TAG"))`) ||
				!strings.Contains(line, `"^/work/my \"app\"/.*/Makefile$"`) || !strings.Contains(line, `"^/work/my \"app\"/\\.github/workflows/.*$"`) {
				t.Errorf("companion: %s", line)
			}
			if prev := lines[i-1]; !strings.Contains(prev, `(subpath "/work/my \"app\"")`) || !strings.Contains(prev, "file-write*") {
				t.Errorf("a companion follows %s", prev)
			}
		}
		if len(companions) != 1 {
			t.Errorf("%+v: %d companions, want 1 for the workspace:\n%s", o, len(companions), strings.Join(companions, "\n"))
		}
	}
	if p := compile(t, strings.Replace(watchPolicy, "  watch_write", "  # watch_write", 1), Options{Tag: "TAG"}); strings.Contains(p, "require-") {
		t.Error("a companion without a watched path")
	}
}
