package generate

import (
	"path"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/policy"
)

// safeEnv are variables that change how tools behave and hold no secrets.
var safeEnv = strings.Fields(`
	CI CLICOLOR CLICOLOR_FORCE COLUMNS EDITOR FORCE_COLOR GIT_EDITOR GIT_PAGER GIT_TERMINAL_PROMPT LINES NO_COLOR PAGER
	TERM_PROGRAM TERM_PROGRAM_VERSION VISUAL
	XDG_CACHE_HOME XDG_CONFIG_HOME XDG_DATA_HOME XDG_RUNTIME_DIR XDG_STATE_HOME
	CARGO_HOME CGO_ENABLED DEVELOPER_DIR GOARCH GOBIN GOCACHE GOFLAGS GOMODCACHE GOOS GOPATH GOPRIVATE GOROOT GOSUMDB GOTOOLCHAIN
	HOMEBREW_PREFIX JAVA_HOME NODE_ENV NVM_DIR PYENV_ROOT RBENV_ROOT RUSTUP_HOME SDKROOT VIRTUAL_ENV npm_config_cache
	DISABLE_AUTOUPDATER DISABLE_ERROR_REPORTING DISABLE_TELEMETRY DISABLE_UPDATES DO_NOT_TRACK`)

// sandboxEnv are set by asbx itself or by the shell for its own use.
var sandboxEnv = strings.Fields(`
	ALL_PROXY HTTPS_PROXY HTTP_PROXY NODE_USE_ENV_PROXY NO_PROXY all_proxy http_proxy https_proxy no_proxy TMPDIR TMPPREFIX
	GIT_SSL_CAINFO SSL_CERT_FILE _ OLDPWD PWD SHLVL __CF_USER_TEXT_ENCODING`)

var secretWords = strings.Fields(`AUTH COOKIE CREDENTIAL CREDENTIALS DSN KEY PASS PASSPHRASE PASSWD PASSWORD PAT PWD SECRET TOKEN WEBHOOK`)

var secretParts = strings.Fields(`ACCESSKEY APIKEY CREDENTIAL PASSW SECRET TOKEN DATABASE_URL REDIS_URL MONGO POSTGRES GOPROXY`)

// looksSecret judges a variable by its name, which is all that is recorded.
func looksSecret(name string) bool {
	name = strings.ToUpper(name)
	for _, w := range strings.Split(name, "_") {
		if slices.Contains(secretWords, w) {
			return true
		}
	}
	return slices.ContainsFunc(secretParts, func(p string) bool { return strings.Contains(name, p) })
}

// environment sorts the variables that the presets do not pass into those the
// draft passes, those that look like secrets, and the rest.
func (s *study) environment(presets *policy.Document) (pass, secrets, rest []string) {
	names, prefixes := map[string]bool{}, map[string]bool{}
	for _, r := range s.runs {
		agent := r.Agent
		if agent == "" {
			agent = path.Base(r.Executable)
		}
		if p := strings.ToUpper(punctuation.ReplaceAllString(agent, "_")); len(p) >= 3 {
			prefixes[p+"_"] = true
		}
		for _, n := range r.EnvNames {
			names[n] = true
		}
	}
	for _, name := range sortedKeys(names) {
		switch {
		case slices.Contains(sandboxEnv, name) || passed(presets, name):
		case looksSecret(name):
			secrets = append(secrets, name)
		case slices.Contains(safeEnv, name), hasAnyPrefix(name, prefixes) && punctuation.ReplaceAllString(name, "_") == name:
			pass = append(pass, name) // a setting addressed to the program itself
		default:
			rest = append(rest, name)
		}
	}
	return pass, secrets, rest
}

func hasAnyPrefix(name string, prefixes map[string]bool) bool {
	for p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func passed(doc *policy.Document, name string) bool {
	for _, p := range doc.EnvPass {
		if prefix, ok := strings.CutSuffix(p.Value, "*"); ok && strings.HasPrefix(name, prefix) || p.Value == name {
			return true
		}
	}
	return slices.ContainsFunc(doc.EnvSet, func(v policy.Setting) bool { return v.Name.Value == name })
}
