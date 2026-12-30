// Package agents is the only code that builds a command line for an agent. It
// holds the cost guards of PLAN.md §12.1: an agent runs against a free
// opencode model, a local model, or the scripted model, and nothing else.
package agents

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Driver says what answers the agent. Exactly one field is set.
type Driver struct {
	Model        string // a free model, for opencode only
	ScriptedPort int    // loopback port of a scriptedmodel.Server
}

type Run struct {
	Agent        string // "opencode", "claude", or "fake"
	Driver       Driver
	Home         string // throwaway home for this run; agent config is written below it
	Workspace    string
	Tmp          string
	Prompt       string
	MCP          map[string][]string // stdio MCP servers: name -> argv
	Instructions string              // text for the agent's own instruction file below Home
	FakeAgent    string              // for "fake": the binary
	FakeScript   string              // for "fake": its script file
}

// Command is what to run, with Workspace as the working directory and an empty
// standard input. Env is complete except for the proxy variables, which asbx
// adds. NO_PROXY must then cover loopback, or the agent sends the scripted
// model's requests to the proxy.
type Command struct {
	Argv []string
	Env  map[string]string
}

// LocalPort is where LM Studio serves the local models on this machine.
const LocalPort = 1234

// localModels are the models outside opencode's own provider that may run. They
// cost nothing either. The ids are exact, because LM Studio loads whatever model
// it is asked for.
var localModels = []string{"lmstudio/google/gemma-4-26b-a4b-qat", "lmstudio/meta/muse-glimmer"}

// Local says whether a model is one of the local ones.
func Local(model string) bool { return slices.Contains(localModels, model) }

const (
	opencodeBin = "/opt/homebrew/bin/opencode"
	claudeBin   = "/opt/homebrew/bin/claude"
	agentPath   = "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
)

var (
	// The strict alphabet keeps out variants ("#") and nested ids ("/").
	freeModel = regexp.MustCompile(`^opencode/[a-z0-9][a-z0-9._-]*-free$`)
	mcpName   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// Prepare checks the cost guards, writes the agent's config below r.Home, and
// returns the command. When it returns an error it has written nothing, unless
// the error is a failed write.
func Prepare(r Run) (*Command, error) {
	if err := check(r); err != nil {
		return nil, fmt.Errorf("agents: refusing to run %q: %w", r.Agent, err)
	}
	env := map[string]string{
		"HOME":   r.Home,
		"USER":   "sandbox",
		"PATH":   agentPath,
		"TERM":   "dumb",
		"LANG":   "en_US.UTF-8",
		"TMPDIR": r.Tmp,
	}
	switch r.Agent {
	case "opencode":
		return prepareOpencode(r, env)
	case "claude":
		return prepareClaude(r, env)
	default:
		return &Command{Argv: []string{r.FakeAgent, r.FakeScript}, Env: env}, nil
	}
}

func check(r Run) error {
	for name, dir := range map[string]string{"home": r.Home, "workspace": r.Workspace, "tmp": r.Tmp} {
		if !filepath.IsAbs(dir) {
			return fmt.Errorf("%s %q is not an absolute path", name, dir)
		}
	}
	owners, err := ownerHomes()
	if err != nil {
		return err
	}
	for _, own := range owners {
		if within(own, r.Home) {
			return fmt.Errorf("home %q is or contains your own home directory", r.Home)
		}
	}
	if r.Driver.Model != "" && r.Driver.ScriptedPort != 0 {
		return errors.New("both a model and a scripted port are set")
	}

	switch r.Agent {
	case "opencode", "claude":
	case "fake":
		if r.FakeAgent == "" || r.FakeScript == "" {
			return errors.New("the fake agent needs a binary and a script")
		}
		resolved, err := filepath.EvalSymlinks(r.FakeAgent)
		if err != nil {
			return err
		}
		if base := filepath.Base(resolved); base == "opencode" || base == "claude" {
			return fmt.Errorf("%s is a real agent", r.FakeAgent)
		}
		return nil
	default:
		return errors.New("unknown agent")
	}

	switch {
	case r.Driver.Model == "" && r.Driver.ScriptedPort == 0:
		return errors.New("neither a model nor a scripted port is set")
	case r.Driver.Model != "" && r.Agent != "opencode":
		return errors.New("this agent runs only against the scripted model")
	case r.Driver.Model != "" && !Local(r.Driver.Model) && !freeModel.MatchString(r.Driver.Model):
		return fmt.Errorf("model %q is neither a free opencode model nor a local one", r.Driver.Model)
	case r.Driver.Model == "" && (r.Driver.ScriptedPort < 1 || r.Driver.ScriptedPort > 65535):
		return fmt.Errorf("scripted port %d is not a port", r.Driver.ScriptedPort)
	}
	if r.Prompt == "" || strings.HasPrefix(r.Prompt, "-") {
		return errors.New("the prompt is empty or would be read as a flag")
	}
	for name, argv := range r.MCP {
		if !mcpName.MatchString(name) || len(argv) == 0 {
			return fmt.Errorf("MCP server %q has a bad name or no command", name)
		}
	}
	for _, own := range owners {
		if within(r.Workspace, own) {
			return fmt.Errorf("workspace %q is inside your own home directory, whose agent config would apply to it", r.Workspace)
		}
	}
	return checkProjectConfig(resolve(r.Workspace))
}

// ownerHomes asks the user database as well as $HOME, which may be a throwaway
// home itself.
func ownerHomes() ([]string, error) {
	env, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	u, err := user.Current()
	if err != nil {
		return nil, err
	}
	return []string{env, u.HomeDir}, nil
}

func resolve(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return filepath.Clean(path)
}

// checkProjectConfig refuses a workspace that carries agent config, because it
// beats the pinned config: a project opencode.json or .claude/settings.json can
// give the provider another address. Agents also read the directories above.
func checkProjectConfig(workspace string) error {
	for dir := workspace; ; dir = filepath.Dir(dir) {
		for _, name := range []string{"opencode.json", "opencode.jsonc", ".opencode",
			".claude/settings.json", ".claude/settings.local.json", ".mcp.json"} {
			if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
				return fmt.Errorf("%s holds agent config that could override the pinned config", filepath.Join(dir, name))
			}
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

// within reports whether path is dir or lies below it, whatever way either is
// spelled.
func within(path, dir string) bool {
	path, dir = resolve(path), resolve(dir)
	target, dirErr := os.Stat(dir)
	for p := path; ; p = filepath.Dir(p) {
		if p == dir {
			return true
		}
		if info, err := os.Stat(p); err == nil && dirErr == nil && os.SameFile(info, target) {
			return true
		}
		if p == filepath.Dir(p) {
			return false
		}
	}
}

func prepareOpencode(r Run, env map[string]string) (*Command, error) {
	model, port, context := r.Driver.Model, 0, 200000
	switch {
	case model == "":
		model, port = "scripted/scripted", r.Driver.ScriptedPort
	case Local(model):
		port, context = LocalPort, 131072
	}
	provider, name, _ := strings.Cut(model, "/")
	config := map[string]any{
		"$schema":     "https://opencode.ai/config.json",
		"model":       model,
		"small_model": model,
		"update":      "disable",
		"share":       "disabled",
		"automations": false,
		"warming":     false,
		"policies": []any{
			map[string]any{"action": "provider.use", "resource": "*", "effect": "deny"},
			map[string]any{"action": "provider.use", "resource": provider, "effect": "allow"},
		},
		// These look for LM Studio, Ollama and vLLM on loopback ports 1234,
		// 11434 and 8000 every 30 seconds.
		"plugins": []any{"-opencode.provider.lmstudio", "-opencode.provider.ollama", "-opencode.provider.vllm"},
	}
	if port != 0 {
		config["providers"] = map[string]any{provider: map[string]any{
			"name":     provider,
			"package":  "@ai-sdk/openai-compatible",
			"settings": map[string]any{"baseURL": fmt.Sprintf("http://127.0.0.1:%d/v1", port), "apiKey": "none"},
			"models": map[string]any{name: map[string]any{
				"name":         name,
				"limit":        map[string]any{"context": context, "output": 8000},
				"capabilities": map[string]any{"tools": true},
			}},
		}}
	}
	if len(r.MCP) > 0 {
		servers := map[string]any{}
		for name, argv := range r.MCP {
			servers[name] = map[string]any{"type": "local", "command": argv}
		}
		config["mcp"] = map[string]any{"servers": servers}
	}
	dir := filepath.Join(r.Home, ".config", "opencode")
	if err := writeConfig(dir, map[string]any{"opencode.json": config}, "AGENTS.md", r.Instructions); err != nil {
		return nil, err
	}
	argv := []string{opencodeBin, "run", "--standalone", "--auto", "--model", model, "--title", "asbx run", "--format", "json", r.Prompt}
	return &Command{Argv: argv, Env: env}, nil
}

func prepareClaude(r Run, env map[string]string) (*Command, error) {
	dir := filepath.Join(r.Home, ".claude")
	for k, v := range map[string]string{
		"ANTHROPIC_BASE_URL":            fmt.Sprintf("http://127.0.0.1:%d", r.Driver.ScriptedPort),
		"ANTHROPIC_AUTH_TOKEN":          "dummy",
		"ANTHROPIC_MODEL":               "scripted",
		"ANTHROPIC_DEFAULT_HAIKU_MODEL": "scripted",
		"CLAUDE_CODE_SUBAGENT_MODEL":    "scripted",
		// The default path, but naming it gives the Keychain entry another
		// name, so the owner's login can never be found.
		"CLAUDE_CONFIG_DIR":                        dir,
		"CLAUDE_CODE_TMPDIR":                       r.Tmp,
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		"CLAUDE_CODE_DISABLE_FEATURE_FLAGS":        "1",
		"DISABLE_TELEMETRY":                        "1",
		"DISABLE_ERROR_REPORTING":                  "1",
		"DISABLE_AUTOUPDATER":                      "1",
		"DISABLE_UPDATES":                          "1",
		"ENABLE_CLAUDEAI_MCP_SERVERS":              "false",
	} {
		env[k] = v
	}
	allowed := []string{"Read", "Edit", "Write", "Bash", "WebFetch"}
	files := map[string]any{"settings.json": map[string]any{"skipWebFetchPreflight": true}}
	if len(r.MCP) > 0 {
		servers := map[string]any{}
		for name, argv := range r.MCP {
			servers[name] = map[string]any{"type": "stdio", "command": argv[0], "args": argv[1:]}
			allowed = append(allowed, "mcp__"+name)
		}
		slices.Sort(allowed)
		files[".claude.json"] = map[string]any{"mcpServers": servers}
	}
	if err := writeConfig(dir, files, "CLAUDE.md", r.Instructions); err != nil {
		return nil, err
	}
	// --allowedTools takes any number of values, so the prompt comes first.
	argv := []string{claudeBin, "-p", r.Prompt, "--permission-mode", "dontAsk", "--allowedTools", strings.Join(allowed, ",")}
	return &Command{Argv: argv, Env: env}, nil
}

func writeConfig(dir string, files map[string]any, instructionFile, instructions string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, v := range files {
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), append(data, '\n'), 0o600); err != nil {
			return err
		}
	}
	if instructions == "" {
		return nil
	}
	return os.WriteFile(filepath.Join(dir, instructionFile), []byte(instructions), 0o600)
}

var versionDir = regexp.MustCompile(`/([0-9]+(?:\.[0-9]+)+[^/]*)/`)

// Version reads an agent's version from where Homebrew installed it, so that
// asking does not start the agent.
func Version(agent string) (string, error) {
	bin := map[string]string{"opencode": opencodeBin, "claude": claudeBin}[agent]
	switch {
	case agent == "fake":
		return "fake", nil
	case bin == "":
		return "", fmt.Errorf("agents: unknown agent %q", agent)
	}
	resolved, err := filepath.EvalSymlinks(bin)
	if err != nil {
		return "", fmt.Errorf("agents: %w", err)
	}
	m := versionDir.FindStringSubmatch(resolved)
	if m == nil {
		return "", fmt.Errorf("agents: no version in the install path %s", resolved)
	}
	return m[1], nil
}
