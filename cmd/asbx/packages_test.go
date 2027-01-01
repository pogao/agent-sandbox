package main

import (
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/policy"
)

// docs/package-proxy-plan.md, unit 1, offline: explain denies every public
// registry and names the option, allows the proxy's host and port, and leaves
// sum.golang.org as toolchain/go has it.
func TestExplainPackageProxy(t *testing.T) {
	s := newSandbox(t)
	file := s.write(s.dirs.Tmp+"/policy.yaml", "version: 0\nextends: [base, toolchain/go, toolchain/node]\npackages:\n  proxy: http://127.0.0.1:18181\n")
	explain := func(kind, target string) (string, int) {
		t.Helper()
		return output(t, policyExplain, "--policy", file, "--workspace", s.dirs.Workspace, kind, target)
	}
	for _, eco := range policy.Ecosystems {
		for _, host := range eco.Registries {
			host = strings.Replace(host, "*", "index", 1)
			out, code := explain("net.connect", host)
			if code != 1 || !strings.Contains(out, "deny rule: packages ") || !strings.Contains(out, "policy.yaml:4:10") || !strings.Contains(out, "closed because packages.proxy is set") {
				t.Errorf("%s: exit %d\n%s", host, code, out)
			}
		}
	}
	if out, code := explain("net.connect", "sum.golang.org"); code != 0 || !strings.Contains(out, "preset:toolchain/go") {
		t.Errorf("sum.golang.org: exit %d\n%s", code, out)
	}
	// explain cannot know that the proxy's port is in use, so toolchain/node's
	// localhost:* may answer first. Both allow it.
	if out, code := explain("net.connect", "127.0.0.1:18181"); code != 0 {
		t.Errorf("the proxy: exit %d\n%s", code, out)
	}
	file = s.write(s.dirs.Tmp+"/go.yaml", "version: 0\nextends: [base, toolchain/go]\npackages:\n  proxy: http://127.0.0.1:18181\n")
	if out, code := explain("net.connect", "localhost:18181"); code != 0 || !strings.Contains(out, "allow rule: packages.proxy 127.0.0.1:18181") {
		t.Errorf("the proxy: exit %d\n%s", code, out)
	}
	if out, code := explain("net.listen", "localhost:18181"); code != 1 {
		t.Errorf("listening on the proxy's port: exit %d\n%s", code, out)
	}
	out, _ := output(t, policyShow, "--policy", file, "--workspace", s.dirs.Workspace, "--resolved")
	for _, want := range []string{"packages.proxy\n  127.0.0.1:18181", "\npackages\n  registry.npmjs.org", "  go        http://127.0.0.1:18181/go "} {
		if !strings.Contains(out, want) {
			t.Errorf("policy show --resolved lacks %q:\n%s", want, out)
		}
	}
}
