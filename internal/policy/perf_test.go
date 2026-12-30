package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pogao/agent-sandbox/internal/event"
)

// The budget in PLAN.md §9.5: 100,000 events against 200 rules in 5 s.
func TestDecideIsFastEnough(t *testing.T) {
	var b strings.Builder
	b.WriteString("version: 0\nextends: [base]\nfilesystem:\n  read:\n")
	for i := range 200 {
		fmt.Fprintf(&b, "    - /opt/tool%d/**/lib*/x\n", i)
	}
	p := load(t, b.String())
	start := time.Now()
	for i := range 100_000 {
		Decide(p, event.Event{Kind: event.FSRead, Target: fmt.Sprintf("/opt/tool%d/a/b/c/file%d.txt", i%200, i)})
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("100,000 decisions against 200 rules took %v, want under 5s", d)
	} else {
		t.Logf("%v", d)
	}
}
