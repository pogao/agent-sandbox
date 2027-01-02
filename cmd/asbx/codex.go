package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// codexSettings is what asbx writes to config.toml in the directory that
// CODEX_HOME names, when that lies in the run's throwaway home. Nothing of it
// comes from the policy. Codex reads these switches in version 0.180.
func codexSettings(workspace string) string {
	text := codexSwitches
	if !strings.ContainsFunc(workspace, unicode.IsControl) {
		// Codex asks at each start whether to trust the project, and would
		// write the answer to this file, which the run may not change.
		text += fmt.Sprintf("\n[projects.\"%s\"]\ntrust_level = \"trusted\"\n", strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(workspace))
	}
	return text
}

const codexSwitches = `# Written by asbx at the start of the run; the run may not change it.
# Give your own settings on Codex's command line: codex -m MODEL, or
# codex -c key=value (docs/running-agents.md).

# asbx's sandbox holds the run; Codex's own would start sandbox-exec inside
# it, which macOS refuses.
sandbox_mode = "danger-full-access"
# The sign-in, if the run has one, is the file that asbx links here.
cli_auth_credentials_store = "file"
check_for_update_on_startup = false
web_search = "disabled"

[history]
persistence = "none"

[analytics]
enabled = false

[feedback]
enabled = false

[otel]
metrics_exporter = "none"

[features]
statsig_gates = false
plugins = false
apps = false
daemon_auto_start = false
daemon_updates = false
`

// setUpCodex prepares the directory that CODEX_HOME names, if it lies in the
// run's throwaway home, as agent/codex's ${state}/codex does: asbx writes
// Codex's settings there, and links the login file to the sign-in that asbx
// keeps for sandboxed runs, if the run may have it. It returns what the run
// says about it.
func setUpCodex(p *policy.Policy, env map[string]string, open bool) ([]string, error) {
	var notes []string
	named := len(policy.CodexNamed(p)) > 0
	if (!open || !named) && (codexMay(p, event.FSRead) || codexMay(p, event.FSWrite)) {
		_, err := os.Lstat(p.Dirs.CodexLogin())
		switch {
		case err == nil && !open:
			notes = append(notes, fmt.Sprintf("the sign-in of Codex in %s is kept from this run: it passes only with --allow-paid-models", tilde(p.Dirs, p.Dirs.CodexLogin())))
		case err == nil:
			notes = append(notes, fmt.Sprintf("the sign-in of Codex in %s is kept from this run: only a rule that names it opens it, as login/codex does", tilde(p.Dirs, p.Dirs.CodexLogin())))
		}
		at, err := glob.Under(p.Dirs.CodexLogin(), "/**")
		if err != nil {
			return nil, err
		}
		p.Hide(policy.Rule{Section: "floor", Text: p.Dirs.CodexLogin(), Origin: policy.Origin{File: "the sign-in of Codex, without --allow-paid-models"}, Path: at})
	}
	home, ok := env["CODEX_HOME"]
	if !ok {
		return notes, nil
	}
	rel, err := filepath.Rel(p.Dirs.Home, home)
	if !p.ThrowawayHome || err != nil || !filepath.IsLocal(rel) {
		return append(notes, fmt.Sprintf("CODEX_HOME is %s, outside a throwaway home, so asbx writes no settings for Codex there, and its own sandbox, which cannot start inside asbx's, stays on", tilde(p.Dirs, home))), nil
	}
	if err := createFresh(p.Dirs.Home, filepath.Join(rel, "config.toml"), codexSettings(p.Dirs.Workspace), 0o600, true); err != nil {
		return nil, fmt.Errorf("writing Codex's settings: %w", err)
	}
	if !open || !codexMay(p, event.FSRead) {
		return notes, nil
	}
	login := filepath.Join(p.Dirs.CodexLogin(), "auth.json")
	if _, err := codexAccount(login); errors.Is(err, os.ErrNotExist) {
		return append(notes, fmt.Sprintf("no sign-in of Codex in %s, so the run has none; sign in once, outside the sandbox: CODEX_HOME=%q codex login",
			tilde(p.Dirs, p.Dirs.CodexLogin()), "$HOME/"+policy.CodexLogin)), nil
	}
	root, err := os.OpenRoot(p.Dirs.Home)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	link := filepath.Join(rel, "auth.json")
	if err := root.Remove(link); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := root.Symlink(login, link); err != nil {
		return nil, fmt.Errorf("linking the sign-in of Codex: %w", err)
	}
	return append(notes, fmt.Sprintf("the run has the sign-in of Codex in %s, and may replace it", tilde(p.Dirs, p.Dirs.CodexLogin()))), nil
}

// codexMay reports whether the policy lets a run read or write the login file
// that asbx keeps for Codex.
func codexMay(p *policy.Policy, kind event.Kind) bool {
	if p.Dirs.RealHome == "" {
		return false
	}
	return policy.Decide(p, event.Event{Kind: kind, Target: p.Dirs.CodexLogin() + "/auth.json"}).Allow
}

// codexAccount reads which account a login file of Codex names, as data: a
// regular file of a reasonable size, with no link followed. It returns a
// digest, so that no account's name or token is ever printed.
func codexAccount(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return "", errors.New("it is a link")
		}
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	const limit = 1 << 20
	if !info.Mode().IsRegular() || info.Size() > limit {
		return "", errors.New("it is not a file of a login's size")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", err
	}
	var login struct {
		Mode   string  `json:"auth_mode"`
		Key    *string `json:"OPENAI_API_KEY"`
		Tokens *struct {
			Account string `json:"account_id"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(data, &login); err != nil {
		return "", errors.New("it is not a login of Codex")
	}
	h := sha256.New()
	fmt.Fprintf(h, "%q\n", login.Mode)
	if login.Tokens != nil {
		fmt.Fprintf(h, "account %q\n", login.Tokens.Account)
	}
	if login.Key != nil {
		fmt.Fprintf(h, "key %q\n", *login.Key)
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// codexWatch notes the account of the login that asbx keeps for Codex before
// a run that may replace it, and returns what to say after the run if it
// changed: a fooled run could put another account's sign-in there, so that
// later runs send their work to that account.
func codexWatch(p *policy.Policy, open bool) func() string {
	if !open || !codexMay(p, event.FSWrite) {
		return func() string { return "" }
	}
	login := filepath.Join(p.Dirs.CodexLogin(), "auth.json")
	before, beforeErr := codexAccount(login)
	return func() string {
		after, err := codexAccount(login)
		where := tilde(p.Dirs, p.Dirs.CodexLogin())
		again := fmt.Sprintf("; sign in again, outside the sandbox: CODEX_HOME=%q codex login", "$HOME/"+policy.CodexLogin)
		switch {
		case errors.Is(beforeErr, os.ErrNotExist) && errors.Is(err, os.ErrNotExist):
			return ""
		case errors.Is(err, os.ErrNotExist):
			return fmt.Sprintf("asbx: WARNING: the run removed the sign-in of Codex in %s%s\n", where, again)
		case err != nil:
			return fmt.Sprintf("asbx: WARNING: after the run, the sign-in of Codex in %s cannot be read as a login: %v%s\n", where, err, again)
		case beforeErr != nil:
			return fmt.Sprintf("asbx: WARNING: the run put a sign-in of Codex in %s%s\n", where, again)
		case after != before:
			return fmt.Sprintf("asbx: WARNING: the sign-in of Codex in %s names another account than before the run%s\n", where, again)
		}
		return ""
	}
}
