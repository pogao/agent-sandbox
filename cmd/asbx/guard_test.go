package main

import (
	"os"
	"slices"
	"testing"

	"github.com/pogao/agent-sandbox/internal/policy"
)

func TestRecordingLeavesPersonalFilesAlone(t *testing.T) {
	d := policy.Dirs{Home: "/Users/dev", RealHome: "/Users/dev", Workspace: "/Users/dev/app"}
	if got := private(d); !slices.Contains(got, "/Users/dev/Library/Mail") || slices.Contains(got, "/Users/dev") {
		t.Errorf("hidden: %q", got)
	}
	d.Home = "/private/tmp/home"
	if got := private(d); !slices.Equal(got, []string{"/Users/dev"}) {
		t.Errorf("hidden from a run with a home of its own: %q", got)
	}
}

// The sensitive list must not leak through a copy, whatever the copy is called.
func TestCopyInLooksAtWhatALinkLeadsTo(t *testing.T) {
	s := newSandbox(t)
	home := s.dirs.Home
	s.must(os.MkdirAll(home+"/.ssh", 0o700))
	s.write(home+"/.ssh/id_ed25519", "CANARY")
	s.write(home+"/notes/plain", "x")
	s.must(os.Symlink(home+"/.ssh/id_ed25519", home+"/notes/key"))
	p := s.load(s.write(t.TempDir()+"/p.yaml", writeAll))
	p.CopyIn = []string{home + "/notes"}
	if err := fillHome(p, t.TempDir(), home); err == nil {
		t.Error("a link to a private key was copied into the throwaway home")
	}
}

func TestSocketPath(t *testing.T) {
	for _, c := range []struct{ name, value, want string }{
		{"SSH_AUTH_SOCK", "/private/tmp/com.apple.launchd.x/Listeners", "/private/tmp/com.apple.launchd.x/Listeners"},
		{"DOCKER_HOST", "unix:///Users/dev/.colima/default/docker.sock", "/Users/dev/.colima/default/docker.sock"},
		{"DOCKER_HOST", "tcp://localhost:2375", ""},
		{"TMUX", "/private/tmp/tmux-501/default,1234,0", "/private/tmp/tmux-501/default"},
		{"KITTY_LISTEN_ON", "unix:/tmp/mykitty", "/tmp/mykitty"},
		{"NVIM", "127.0.0.1:6666", ""},
		{"REX_SERVER", "unix:///Users/dev/Library/Application%20Support/rex/server.sock", "/Users/dev/Library/Application Support/rex/server.sock"},
		{"SSH_AUTH_SOCK", "", ""},
		{"SSH_AUTH_SOCK", "relative/agent", ""},
	} {
		if got := socketPath(c.name, c.value); got != c.want {
			t.Errorf("%s=%s: %q, want %q", c.name, c.value, got, c.want)
		}
	}
}
