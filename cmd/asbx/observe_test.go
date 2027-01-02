package main

import (
	"slices"
	"strings"
	"testing"
)

// A recording does not get what looks like a secret, or a way to a service
// outside the sandbox, unless the owner names it.
func TestObserveWithholdsSecrets(t *testing.T) {
	env := map[string]string{
		"PATH": "/usr/bin", "HOME": "/h", "EDITOR": "vi", "GIT_AUTHOR_NAME": "x", "LANG": "C", "KEYBOARD_LAYOUT": "us",
		"NPM_TOKEN": "t", "HF_TOKEN": "t", "AWS_SECRET_ACCESS_KEY": "k", "DB_PASSWORD": "p", "DATABASE_URL": "u", "SENTRY_DSN": "d",
		"NPM_CONFIG__AUTH": "a", "STRIPE_API_KEY": "k", "SSH_AUTH_SOCK": "/s", "TMUX": "/t,1,0", "KITTY_LISTEN_ON": "unix:/k",
		"MY_CREDENTIALS": "c", "bad\x1bname_TOKEN": "t",
	}
	got, held := withhold(env, []string{"HF_TOKEN"})
	for _, name := range []string{"PATH", "HOME", "EDITOR", "GIT_AUTHOR_NAME", "LANG", "KEYBOARD_LAYOUT", "HF_TOKEN"} {
		if _, ok := got[name]; !ok {
			t.Errorf("%s is withheld", name)
		}
	}
	want := []string{"AWS_SECRET_ACCESS_KEY", "DATABASE_URL", "DB_PASSWORD", "KITTY_LISTEN_ON", "MY_CREDENTIALS", "NPM_CONFIG__AUTH", "NPM_TOKEN",
		"SENTRY_DSN", "SSH_AUTH_SOCK", "STRIPE_API_KEY", "TMUX", `"bad\x1bname_TOKEN"`}
	slices.Sort(want)
	if !slices.Equal(held, want) {
		t.Errorf("withheld %q\nwant     %q", held, want)
	}
	for _, name := range held {
		if _, ok := got[name]; ok {
			t.Errorf("%s is passed", name)
		}
	}
}

// run takes neither of observe's flags for what a recording may do.
func TestRunRefusesObserveFlags(t *testing.T) {
	for _, flags := range [][]string{{"--allow-write", "/tmp/x"}, {"--pass", "NPM_TOKEN"}} {
		// Should the check go, the run stays in directories of the test's own.
		args := append(flags, "--workspace", t.TempDir(), "--out", t.TempDir()+"/out", "--", "true")
		if err := run(args); err == nil || !strings.Contains(err.Error(), "belongs to observe") {
			t.Errorf("run %v: %v", args, err)
		}
	}
}
