package event

import (
	"strings"
	"testing"
	"time"
)

func TestHomesPath(t *testing.T) {
	same := Homes{Home: "/Users/dev", RealHome: "/Users/dev"}
	throwaway := Homes{Home: "/private/tmp/asbx-home-1", RealHome: "/Users/dev"}
	inside := Homes{Home: "/Users/dev/.asbx/home", RealHome: "/Users/dev"}
	for _, c := range []struct {
		h          Homes
		path, want string
	}{
		{same, "/Users/dev/.ssh/id", "~/.ssh/id"},
		{same, "/Users/dev", "~"},
		{same, "/Users/developer/x", "/Users/developer/x"},
		{same, "/etc/hosts", "/etc/hosts"},
		{throwaway, "/Users/dev/.ssh/id", "${realhome}/.ssh/id"},
		{throwaway, "/Users/dev", "${realhome}"},
		{throwaway, "/private/tmp/asbx-home-1/.gitconfig", "~/.gitconfig"},
		{throwaway, "/private/tmp/asbx-home-10/x", "/private/tmp/asbx-home-10/x"},
		// The longer home wins: a run's home inside the account's is ~.
		{inside, "/Users/dev/.asbx/home/.cache/x", "~/.cache/x"},
		{inside, "/Users/dev/.asbx/home", "~"},
		{inside, "/Users/dev/.asbx/homely", "${realhome}/.asbx/homely"},
		{inside, "/Users/dev/.asbx", "${realhome}/.asbx"},
		// macOS ignores letter case, so a path in another case is in the home.
		{throwaway, "/users/DEV/.ssh/id", "${realhome}/.ssh/id"},
		{throwaway, "unix:/Users/dev/.docker/run/docker.sock", "unix:${realhome}/.docker/run/docker.sock"},
		{throwaway, "example.com:443", "example.com:443"},
		// And a home that holds the account's does not take its name.
		{Homes{Home: "/Users", RealHome: "/Users/dev"}, "/Users/dev/x", "${realhome}/x"},
		{Homes{Home: "/Users", RealHome: "/Users/dev"}, "/Users/other", "~/other"},
		{Homes{}, "/Users/dev/x", "/Users/dev/x"},
		{Homes{Home: "/", RealHome: "/"}, "/Users/dev/x", "/Users/dev/x"},
	} {
		if got := c.h.Path(c.path); got != c.want {
			t.Errorf("%+v.Path(%q) = %q, want %q", c.h, c.path, got, c.want)
		}
	}
}

func TestHomesText(t *testing.T) {
	throwaway := Homes{Home: "/private/tmp/asbx-home-1", RealHome: "/Users/dev"}
	for _, c := range []struct{ text, want string }{
		{"run output /Users/dev/repos/p/runs/x", "run output ${realhome}/repos/p/runs/x"},
		{"/Users/dev/policies/p.yaml:3:5", "${realhome}/policies/p.yaml:3:5"},
		{"${workspace}/.git leads to /Users/dev/repos/p/.git/objects/**", "${workspace}/.git leads to ${realhome}/repos/p/.git/objects/**"},
		{"cut Sandbox: perl(55) deny(1) file-read-data /Users/dev/ddd<…>", "cut Sandbox: perl(55) deny(1) file-read-data ${realhome}/ddd<…>"},
		{"asbx stopped early: workspace /Users/dev contains the home directory /Users/dev; run elsewhere", "asbx stopped early: workspace ${realhome} contains the home directory ${realhome}; run elsewhere"},
		{`{"target":"/Users/dev/x","home":"/private/tmp/asbx-home-1"}`, `{"target":"${realhome}/x","home":"~"}`},
		{"  written at /Users/dev/p.yaml:1:1\n  /Users/dev\n", "  written at ${realhome}/p.yaml:1:1\n  ${realhome}\n"},
		{"unix:/Users/dev/s.sock (/private/tmp/asbx-home-1/x)", "unix:${realhome}/s.sock (~/x)"},
		// Not a home: inside another name, or a longer name.
		{"/private/Users/dev/x", "/private/Users/dev/x"},
		{"/Users/dev.old/x and /Users/dev-2", "/Users/dev.old/x and /Users/dev-2"},
		{"preset:base:43:7", "preset:base:43:7"},
	} {
		if got := throwaway.Text(c.text); got != c.want {
			t.Errorf("Text(%q)\n = %q\nwant %q", c.text, got, c.want)
		}
	}
	if got := (Homes{}).Text("/Users/dev/x"); got != "/Users/dev/x" {
		t.Errorf("no homes: %q", got)
	}
}

// trace summary does not write the account's home out, in the variables, the
// program, the denials, or a socket's path.
func TestSummaryWritesHomesShort(t *testing.T) {
	const real = "/Users/dev"
	tr := &Trace{Header: Header{Mode: "enforce", Executable: real + "/.local/bin/agent",
		Home: "/private/tmp/asbx-home-1", RealHome: real, Workspace: real + "/repos/p", Tmp: "/private/tmp/asbx-2",
		Start: time.Unix(1, 0), End: time.Unix(2, 0)},
		Records: []Record{
			{RawOp: "file-read-data", Arg: real + "/.ssh/id", Verdict: Deny, Proc: "cat", Count: 1},
			{RawOp: "network-outbound", Arg: real + "/.docker/run/docker.sock", Verdict: Allow, Proc: "docker", Count: 1},
			{RawOp: "process-exec*", Arg: real + "/.local/bin/tool", Verdict: Allow, Proc: "agent", Count: 1},
		}}
	out := Summary(tr)
	for _, want := range []string{
		"enforce run of ${realhome}/.local/bin/agent",
		"~ = /private/tmp/asbx-home-1, ${workspace} = ${realhome}/repos/p, ${tmp} = /private/tmp/asbx-2",
		"fs.read     ${realhome}/.ssh/id  (cat)",
		"unix:${realhome}/.docker/run/docker.sock",
		"${realhome}/.local/bin/tool",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, real) {
		t.Errorf("the account's home is written out:\n%s", out)
	}
	tr.Home = real + "/.asbx/home"
	if out := Summary(tr); !strings.Contains(out, "~ = ${realhome}/.asbx/home, ") || strings.Contains(out, real) {
		t.Errorf("with a home inside the account's:\n%s", out)
	}
	tr.Home = real
	if out := Summary(tr); !strings.Contains(out, "~ = ~, ${workspace} = ~/repos/p, ") {
		t.Errorf("with the account's home as the run's:\n%s", out)
	} else if strings.Contains(out, real) {
		t.Errorf("the account's home is written out:\n%s", out)
	}
}
