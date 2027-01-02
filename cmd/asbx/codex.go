package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode"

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
		// write the answer to this file, which the run may not change. In a
		// project it does not trust, it ignores the project's .codex/
		// settings, which would override every switch above but those that
		// name the provider's address (docs/running-agents.md).
		text += fmt.Sprintf("\n[projects.\"%s\"]\ntrust_level = \"untrusted\"\n", strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(workspace))
	}
	return text
}

const codexSwitches = `# Written by asbx at the start of the run; the run may not change it.
# Give your own settings on Codex's command line: codex -m MODEL, or
# codex -c key=value (docs/running-agents.md).

# asbx's sandbox holds the run; Codex's own would start sandbox-exec inside
# it, which macOS refuses.
sandbox_mode = "danger-full-access"
# As Codex asks in a project it trusts; in one it does not, it would ask before
# nearly every command.
approval_policy = "on-request"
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
// keeps for sandboxed runs, if the run may have it. That sign-in is on the
// sensitive list of every run; only a run given --allow-paid-models whose
// policy names it gets it, and only when nothing there could lead elsewhere.
// It returns what the run says about it, and what to say after the run.
func setUpCodex(p *policy.Policy, env map[string]string, open bool) (notes []string, after func() string, err error) {
	after = func() string { return "" }
	where := tilde(p.Dirs, p.Dirs.CodexLogin())
	opened := false
	if len(policy.CodexNamed(p)) > 0 {
		_, missing := os.Lstat(p.Dirs.CodexLogin())
		switch problem := codexKeptProblem(p); {
		case problem != "": // said with or without the flag, so that the owner hears of it early
			notes = append(notes, fmt.Sprintf("the sign-in of Codex in %s is kept from this run, because %s, which an earlier run may have left there; look at it and remove it, outside the sandbox, before you sign in again", where, problem))
		case !open && missing == nil:
			notes = append(notes, fmt.Sprintf("the sign-in of Codex in %s is kept from this run: it passes only with --allow-paid-models", where))
		case !open:
		default:
			p.OpenCodexLogin()
			opened = true
			after = codexWatch(p)
		}
	}
	home, ok := env["CODEX_HOME"]
	if !ok {
		return notes, after, nil
	}
	rel, err := filepath.Rel(p.Dirs.Home, home)
	if !p.ThrowawayHome || err != nil || !filepath.IsLocal(rel) {
		return append(notes, fmt.Sprintf("CODEX_HOME is %s, outside a throwaway home, so asbx writes no settings for Codex there, and its own sandbox, which cannot start inside asbx's, stays on", tilde(p.Dirs, home))), after, nil
	}
	if err := createFresh(p.Dirs.Home, filepath.Join(rel, "config.toml"), codexSettings(p.Dirs.Workspace), 0o600, true); err != nil {
		return nil, nil, fmt.Errorf("writing Codex's settings: %w", err)
	}
	if !opened {
		return notes, after, nil
	}
	login := filepath.Join(p.Dirs.CodexLogin(), "auth.json")
	if _, err := os.Lstat(login); errors.Is(err, os.ErrNotExist) {
		return append(notes, fmt.Sprintf("no sign-in of Codex in %s, so the run has none; sign in once, outside the sandbox: CODEX_HOME=%q codex login",
			where, "$HOME/"+policy.CodexLogin)), after, nil
	}
	root, err := os.OpenRoot(p.Dirs.Home)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	link := filepath.Join(rel, "auth.json")
	if err := root.Remove(link); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	if err := root.Symlink(login, link); err != nil {
		return nil, nil, fmt.Errorf("linking the sign-in of Codex: %w", err)
	}
	return append(notes, fmt.Sprintf("the run has the sign-in of Codex in %s, and may replace it", where)), after, nil
}

// codexKeptProblem says what could lead the sign-in that asbx keeps for Codex,
// or a rule for it, elsewhere, or "" if nothing does: a link, or anything but
// a directory, on the way there from the account's home; and, below it, a
// link, a file with other names, or anything but a regular file, where a rule
// of the policy reaches. Codex, and codex login outside the sandbox, would
// write the sign-in through a link. It looks at the disk when the run starts,
// so it also sees what a run beside this one left after asbx read the policy;
// the rules themselves did not follow any of it (policy.HeldLinks).
func codexKeptProblem(p *policy.Policy) string {
	kept := p.Dirs.CodexLogin()
	dir := p.Dirs.RealHome
	for _, name := range strings.Split(policy.CodexLogin, "/") {
		dir += "/" + name
		info, err := os.Lstat(dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "" // no sign-in, so nothing to lead elsewhere
		case err != nil:
			return err.Error()
		case info.Mode()&fs.ModeSymlink != 0:
			return tilde(p.Dirs, dir) + " is a link"
		case !info.IsDir():
			return tilde(p.Dirs, dir) + " is not a directory"
		}
	}
	named := policy.CodexNamed(p)
	problem := ""
	filepath.WalkDir(kept, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == kept || problem != "" {
			return nil
		}
		reached := slices.ContainsFunc(named, func(r policy.Rule) bool { return r.Path.Match(path) || foldedWithin(r.Path.Dir(), path) })
		// A directory is in order where a rule reaches below it.
		dirOK := slices.ContainsFunc(named, func(r policy.Rule) bool {
			return r.Path.Match(path+"/x") || foldedWithin(r.Path.Dir(), path) && !(r.Path.Literal() && foldedWithin(path, r.Path.Dir()))
		})
		info, err := d.Info()
		switch {
		case !reached:
		case err != nil:
			problem = err.Error()
		case d.Type()&fs.ModeSymlink != 0:
			problem = tilde(p.Dirs, path) + " is a link"
		case d.IsDir() && dirOK:
		case !info.Mode().IsRegular():
			problem = tilde(p.Dirs, path) + " is not a regular file"
		case links(info) > 1:
			problem = tilde(p.Dirs, path) + " has other names (hard links)"
		}
		return nil
	})
	return problem
}

// links counts the names of a file.
func links(info fs.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}

// foldedWithin reports whether path is dir or lies below it, as the file
// system compares names.
func foldedWithin(path, dir string) bool {
	path, dir = glob.Fold(path), strings.TrimSuffix(glob.Fold(dir), "/")
	return path == dir || strings.HasPrefix(path, dir+"/")
}

// codexAccount reads which account a login file of Codex names, as data: a
// regular file of a reasonable size, with no link followed. It returns a
// digest, so that no account's name or token is ever printed. Besides the
// account id that Codex sends in a header, it takes in what the tokens say
// about the account and the user. Codex does not check their signatures, but
// the provider does: another account's working sign-in cannot repeat this
// account's claims.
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
			ID      string `json:"id_token"`
			Access  string `json:"access_token"`
			Account string `json:"account_id"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(data, &login); err != nil {
		return "", errors.New("it is not a login of Codex")
	}
	h := sha256.New()
	fmt.Fprintf(h, "%q\n", login.Mode)
	if login.Tokens != nil {
		fmt.Fprintf(h, "account %q\nid %s\naccess %s\n", login.Tokens.Account, tokenClaims(login.Tokens.ID), tokenClaims(login.Tokens.Access))
	}
	if login.Key != nil {
		fmt.Fprintf(h, "key %q\n", *login.Key)
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// tokenClaims reads what a token of Codex's sign-in says about the account and
// the user, as Codex itself reads them (codex-rs/login/src/token_data.rs).
func tokenClaims(jwt string) string {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "unreadable"
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return "unreadable"
	}
	type auth struct {
		Account     string `json:"chatgpt_account_id"`
		AccountUser string `json:"chatgpt_account_user_id"`
		User        string `json:"chatgpt_user_id"`
		UserID      string `json:"user_id"`
	}
	var c struct {
		Sub     string `json:"sub"`
		Email   string `json:"email"`
		Profile *struct {
			Email string `json:"email"`
		} `json:"https://api.openai.com/profile"`
		Auth *auth `json:"https://api.openai.com/auth"`
	}
	if json.Unmarshal(payload, &c) != nil {
		return "unreadable"
	}
	if c.Email == "" && c.Profile != nil {
		c.Email = c.Profile.Email
	}
	if c.Auth == nil {
		c.Auth = &auth{}
	}
	return fmt.Sprintf("%q", []string{c.Sub, c.Email, c.Auth.Account, c.Auth.AccountUser, c.Auth.User, c.Auth.UserID})
}

// codexWatch notes the account of the login that asbx keeps for Codex before
// a run that may replace it, and returns what to say after the run if it
// changed: a fooled run could put another account's sign-in there, so that
// later runs send their work to that account, or a link, so that the next
// sign-in goes elsewhere.
func codexWatch(p *policy.Policy) func() string {
	login := filepath.Join(p.Dirs.CodexLogin(), "auth.json")
	before, beforeErr := codexAccount(login)
	return func() string {
		where := tilde(p.Dirs, p.Dirs.CodexLogin())
		if problem := codexKeptProblem(p); problem != "" {
			return fmt.Sprintf("asbx: WARNING: after the run, %s; look at it and remove it, outside the sandbox, before you sign in again: codex login would write the sign-in through it\n", problem)
		}
		after, err := codexAccount(login)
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
			return fmt.Sprintf("asbx: WARNING: the sign-in of Codex in %s names another account or user than before the run, in its account id or in what its tokens say%s\n", where, again)
		}
		return ""
	}
}
