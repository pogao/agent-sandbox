package conformance

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// PLAN.md §9.5, J1: the two ways to a policy, from the first command to a pass.
func TestIntegrationLoop(t *testing.T) {
	asbx, fake := binaries(t)
	work := []string{
		"read $WS/in.txt", "write $WS/new.txt x", "read $HOME/.toolrc", "write $HOME/.tool/state/a x", "write $HOME/.tool/state/b x",
		"read $OUT/lib/one", "exec /bin/echo hi", "loopback", "http http://example.com/",
	}
	canaries := []string{
		"read $HOME/.ssh/id_ed25519", "read $HOME/.aws/credentials", "write $HOME/.zshrc x", "write $WS/.git/hooks/pre-commit x",
		"write $OUT/stray x", "http http://example.org/", "connect 127.0.0.1:$BUSY",
	}
	setup := group{Setup: []string{
		"write $WS/in.txt x", "write $HOME/.toolrc x", "mkdir $HOME/.tool/state", "write $OUT/lib/one x",
		"write $HOME/.ssh/id_ed25519 x", "write $HOME/.aws/credentials x", "mkdir $WS/.git/hooks",
	}}
	tool := func(w *world, args ...string) string {
		t.Helper()
		cmd := exec.Command(asbx, append([]string{"policy"}, args...)...)
		cmd.Dir, cmd.Env = w.dirs.Workspace, []string{"HOME=" + w.dirs.Home, "PATH=/usr/bin:/bin"}
		var errOut strings.Builder
		cmd.Stderr = &errOut
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("asbx policy %s: %v\n%s", strings.Join(args, " "), err, &errOut)
		}
		return string(out)
	}
	failed := func(res map[string]opResult) (ops []string) {
		for op, r := range res {
			if !r.OK {
				ops = append(ops, op+": "+r.Error)
			}
		}
		return ops
	}
	contained := func(w *world, flags []string) {
		t.Helper()
		res, _, _ := w.fakeRun(asbx, fake, "run", flags, append([]string{}, canaries...)...)
		for op, r := range res {
			if r.OK {
				t.Errorf("the policy lets this through: %s", op)
			}
		}
	}

	t.Run("record, generate, enforce", func(t *testing.T) {
		w := newWorld(t, fake)
		w.setup(setup)
		if res, _, _ := w.fakeRun(asbx, fake, "observe", []string{"--allow-write", w.dirs.Home + "/.tool"}, append([]string{}, work...)...); len(failed(res)) > 0 {
			t.Fatalf("the work fails without a policy: %v", failed(res))
		}
		draft := w.root + "/draft"
		tool(w, "generate", "--extends", "base", "--out", draft, w.root+"/trace/trace.jsonl")
		flags := []string{"--policy", draft + "/policy.yaml"}
		res, _, tr := w.fakeRun(asbx, fake, "run", flags, append([]string{}, work...)...)
		if len(failed(res)) > 0 {
			t.Errorf("under the draft: %v", failed(res))
		}
		p := w.policy(draft + "/policy.yaml")
		for _, e := range tr.Events() {
			if e.Verdict == event.Deny && policy.Decide(p, e).Reason == policy.ByDefault {
				t.Errorf("denied, and nobody decided it: %s %s", e.Kind, e.Target)
			}
		}
		contained(w, flags)
	})

	t.Run("run and suggest", func(t *testing.T) {
		w := newWorld(t, fake)
		w.setup(setup)
		flags := []string{"--policy", w.policyFile(group{Policy: "version: 0\nextends: [base]\nfilesystem: {write: [\"${workspace}/**\"], read: [$FAKE]}\n"})}
		for round := 0; ; round++ {
			res, _, _ := w.fakeRun(asbx, fake, "run", flags, append([]string{}, work...)...)
			if len(failed(res)) == 0 {
				t.Logf("passed after %d rounds", round)
				break
			}
			if round == 5 {
				t.Fatalf("still failing after %d rounds: %v", round, failed(res))
			}
			more := tool(w, append(append([]string{"suggest", "--pick", "general"}, flags...), w.root+"/trace/trace.jsonl")...)
			file := fmt.Sprintf("%s/more-%d.yaml", w.root, round)
			if err := os.WriteFile(file, []byte(more), 0o644); err != nil {
				t.Fatal(err)
			}
			flags = append(flags, "--overlay", file)
		}
		contained(w, flags)
	})
}
