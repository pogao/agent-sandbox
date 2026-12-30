package agents

import (
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const freeID = "opencode/deepseek-v4.1-flash-free"

func newRun(t *testing.T, agent string, d Driver) Run {
	t.Helper()
	// Keeps a failing guard away from the real home directory.
	t.Setenv("HOME", filepath.Join(t.TempDir(), "owner"))
	dir := t.TempDir()
	r := Run{Agent: agent, Driver: d, Home: filepath.Join(dir, "home"), Workspace: filepath.Join(dir, "ws"),
		Tmp: filepath.Join(dir, "tmp"), Prompt: "do it"}
	for _, d := range []string{r.Home, r.Workspace, r.Tmp, os.Getenv("HOME")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// refused checks that Prepare fails for the expected reason and leaves nothing
// behind.
func refused(t *testing.T, r Run, reason string) {
	t.Helper()
	files := func() (out []string) {
		for _, root := range []string{filepath.Dir(r.Workspace), os.Getenv("HOME")} {
			filepath.WalkDir(root, func(p string, _ fs.DirEntry, _ error) error { out = append(out, p); return nil })
		}
		return out
	}
	before := files()
	cmd, err := Prepare(r)
	if err == nil {
		t.Fatalf("accepted: %v", cmd.Argv)
	}
	if !strings.Contains(err.Error(), reason) {
		t.Errorf("refused with %q, want the reason %q", err, reason)
	}
	if after := files(); !slices.Equal(before, after) {
		t.Errorf("a refused run wrote files: %v", after)
	}
}

func TestOpencodeNeedsAFreeModel(t *testing.T) {
	for _, model := range []string{
		"anthropic/claude-opus-5.6",
		"opencode/big-pickle",
		"openrouter/deepseek-free",
		"xopencode/deepseek-free",
		"opencode/claude-free-trial",
		"opencode/claude#x-free",
		"opencode/anthropic/claude-free",
		"opencode/-free",
		"opencode/deepseek-free\nanthropic/x",
		"lmstudio/qwen",
		"lmstudio/google/gemma-4-26b-a4b-qat",
		LocalModel + "-2",
		"x" + LocalModel,
		freeID + " ",
	} {
		t.Run(model, func(t *testing.T) {
			refused(t, newRun(t, "opencode", Driver{Model: model}), "neither a free opencode model nor the local one")
		})
	}
}

func TestClaudeRunsOnlyAgainstTheScriptedModel(t *testing.T) {
	refused(t, newRun(t, "claude", Driver{Model: freeID}), "only against the scripted model")
	refused(t, newRun(t, "claude", Driver{Model: LocalModel}), "only against the scripted model")
	refused(t, newRun(t, "claude", Driver{Model: "sonnet"}), "only against the scripted model")
}

func TestDriverMustBeSet(t *testing.T) {
	refused(t, newRun(t, "opencode", Driver{}), "neither a model nor a scripted port")
	refused(t, newRun(t, "claude", Driver{}), "neither a model nor a scripted port")
}

func TestBothDriversAreRefused(t *testing.T) {
	for _, agent := range []string{"opencode", "claude", "fake"} {
		refused(t, newRun(t, agent, Driver{Model: freeID, ScriptedPort: 4000}), "both a model and a scripted port")
	}
}

func TestScriptedPortMustBeAPort(t *testing.T) {
	for _, port := range []int{-1, 65536} {
		refused(t, newRun(t, "claude", Driver{ScriptedPort: port}), "is not a port")
	}
}

func TestUnknownAgentIsRefused(t *testing.T) {
	for _, agent := range []string{"", "codex", "Claude", "/opt/homebrew/bin/claude"} {
		refused(t, newRun(t, agent, Driver{ScriptedPort: 4000}), "unknown agent")
	}
}

func TestFakeAgentIsNotARealAgent(t *testing.T) {
	r := newRun(t, "fake", Driver{})
	r.FakeScript = "script"
	dir := t.TempDir()
	r.FakeAgent = filepath.Join(dir, "innocent")
	if err := os.WriteFile(filepath.Join(dir, "claude"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("claude", r.FakeAgent); err != nil {
		t.Fatal(err)
	}
	refused(t, r, "is a real agent")
}

func TestPromptCannotBecomeAFlag(t *testing.T) {
	for _, prompt := range []string{"", "--model=anthropic/claude-opus-5.6"} {
		r := newRun(t, "opencode", Driver{ScriptedPort: 4000})
		r.Prompt = prompt
		refused(t, r, "read as a flag")
	}
}

func TestMCPNameCannotWidenTheToolList(t *testing.T) {
	r := newRun(t, "claude", Driver{ScriptedPort: 4000})
	r.MCP = map[string][]string{"x,Agent": {"/bin/cat"}}
	refused(t, r, "MCP server")
}

func TestOwnerHomeIsNeverUsed(t *testing.T) {
	r := newRun(t, "opencode", Driver{ScriptedPort: 4000})
	owner := os.Getenv("HOME")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(owner, link); err != nil {
		t.Fatal(err)
	}
	for _, home := range []string{owner, filepath.Dir(owner), "/", link} {
		bad := r
		bad.Home = home
		refused(t, bad, "your own home directory")
	}
	project := filepath.Join(owner, "project")
	if err := os.Mkdir(project, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, ws := range []string{owner, project, filepath.Join(link, "project")} {
		bad := r
		bad.Workspace = ws
		refused(t, bad, "inside your own home directory")
	}
}

func TestPathsMustBeAbsolute(t *testing.T) {
	r := newRun(t, "claude", Driver{ScriptedPort: 4000})
	r.Home = "home"
	refused(t, r, "not an absolute path")
}

func TestWorkspaceConfigIsRefused(t *testing.T) {
	for _, name := range []string{"opencode.json", "opencode.jsonc", ".opencode/opencode.json",
		".claude/settings.json", ".claude/settings.local.json", ".mcp.json", "../opencode.json"} {
		t.Run(name, func(t *testing.T) {
			r := newRun(t, "opencode", Driver{ScriptedPort: 4000})
			file := filepath.Join(r.Workspace, name)
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte("{}"), 0o644); err != nil {
				t.Fatal(err)
			}
			refused(t, r, "could override the pinned config")
		})
	}
}

func prepare(t *testing.T, r Run) *Command {
	t.Helper()
	cmd, err := Prepare(r)
	if err != nil {
		t.Fatal(err)
	}
	return cmd
}

func readJSON(t *testing.T, parts ...string) (m map[string]any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestOpencodeConfigIsPinned(t *testing.T) {
	for _, tc := range []struct {
		driver          Driver
		model, provider string
	}{
		{Driver{Model: freeID}, freeID, "opencode"},
		{Driver{ScriptedPort: 4000}, "scripted/scripted", "scripted"},
		{Driver{Model: LocalModel}, LocalModel, "lmstudio"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			r := newRun(t, "opencode", tc.driver)
			r.MCP = map[string][]string{"notes": {"/bin/cat", "-u"}}
			r.Instructions = "Be careful."
			cmd := prepare(t, r)
			want := []string{"/opt/homebrew/bin/opencode", "run", "--standalone", "--auto", "--model", tc.model,
				"--title", "asbx run", "--format", "json", "do it"}
			if !slices.Equal(cmd.Argv, want) {
				t.Errorf("argv %q", cmd.Argv)
			}

			dir := filepath.Join(r.Home, ".config/opencode")
			got := readJSON(t, dir, "opencode.json")
			for key, want := range map[string]any{
				"model": tc.model, "small_model": tc.model,
				"update": "disable", "share": "disabled", "automations": false, "warming": false,
				"policies": []any{
					map[string]any{"action": "provider.use", "resource": "*", "effect": "deny"},
					map[string]any{"action": "provider.use", "resource": tc.provider, "effect": "allow"},
				},
				"plugins": []any{"-opencode.provider.lmstudio", "-opencode.provider.ollama", "-opencode.provider.vllm"},
				"mcp":     map[string]any{"servers": map[string]any{"notes": map[string]any{"type": "local", "command": []any{"/bin/cat", "-u"}}}},
			} {
				if !reflect.DeepEqual(got[key], want) {
					t.Errorf("%s = %v, want %v", key, got[key], want)
				}
			}
			providers, _ := got["providers"].(map[string]any)
			if tc.provider == "opencode" && providers != nil {
				t.Errorf("a free-model run defines providers: %v", providers)
			}
			if url := map[string]string{"scripted": "http://127.0.0.1:4000/v1", "lmstudio": "http://127.0.0.1:1234/v1"}[tc.provider]; url != "" {
				provider := providers[tc.provider].(map[string]any)
				_, named := provider["models"].(map[string]any)[strings.TrimPrefix(tc.model, tc.provider+"/")]
				if len(providers) != 1 || provider["settings"].(map[string]any)["baseURL"] != url || !named {
					t.Errorf("providers = %v", providers)
				}
			}
			if b, _ := os.ReadFile(filepath.Join(dir, "AGENTS.md")); string(b) != "Be careful." {
				t.Errorf("AGENTS.md = %q", b)
			}
		})
	}
}

func TestClaudeCommand(t *testing.T) {
	r := newRun(t, "claude", Driver{ScriptedPort: 4000})
	r.MCP = map[string][]string{"notes": {"/bin/cat", "-u"}}
	r.Instructions = "Be careful."
	cmd := prepare(t, r)
	want := []string{"/opt/homebrew/bin/claude", "-p", "do it", "--permission-mode", "dontAsk",
		"--allowedTools", "Bash,Edit,Read,WebFetch,Write,mcp__notes"}
	if !slices.Equal(cmd.Argv, want) {
		t.Errorf("argv %q", cmd.Argv)
	}
	dir := filepath.Join(r.Home, ".claude")
	if got := readJSON(t, dir, "settings.json"); got["skipWebFetchPreflight"] != true {
		t.Errorf("settings %v", got)
	}
	servers := map[string]any{"notes": map[string]any{"type": "stdio", "command": "/bin/cat", "args": []any{"-u"}}}
	if got := readJSON(t, dir, ".claude.json"); !reflect.DeepEqual(got["mcpServers"], servers) {
		t.Errorf("MCP servers %v", got)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "CLAUDE.md")); string(b) != "Be careful." {
		t.Errorf("CLAUDE.md = %q", b)
	}
}

// Every variable is listed, so nothing can come in from the parent unnoticed.
func TestEnvIsBuiltFromScratch(t *testing.T) {
	for _, name := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "OPENAI_API_KEY", "OPENCODE_API_KEY",
		"AWS_SECRET_ACCESS_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "OPENCODE_CONFIG_CONTENT", "XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR"} {
		t.Setenv(name, "from-the-parent")
	}
	common := func(r Run) map[string]string {
		return map[string]string{"HOME": r.Home, "USER": "sandbox", "PATH": "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
			"TERM": "dumb", "LANG": "en_US.UTF-8", "TMPDIR": r.Tmp}
	}

	r := newRun(t, "opencode", Driver{ScriptedPort: 4000})
	if got := prepare(t, r).Env; !maps.Equal(got, common(r)) {
		t.Errorf("opencode env %v", got)
	}

	r = newRun(t, "fake", Driver{})
	r.FakeAgent, r.FakeScript = "/bin/cat", "script"
	cmd := prepare(t, r)
	if !maps.Equal(cmd.Env, common(r)) || !slices.Equal(cmd.Argv, []string{"/bin/cat", "script"}) {
		t.Errorf("fake: %+v", cmd)
	}

	r = newRun(t, "claude", Driver{ScriptedPort: 4000})
	want := common(r)
	maps.Copy(want, map[string]string{
		"ANTHROPIC_BASE_URL": "http://127.0.0.1:4000", "ANTHROPIC_AUTH_TOKEN": "dummy",
		"ANTHROPIC_MODEL": "scripted", "ANTHROPIC_DEFAULT_HAIKU_MODEL": "scripted", "CLAUDE_CODE_SUBAGENT_MODEL": "scripted",
		"CLAUDE_CONFIG_DIR": filepath.Join(r.Home, ".claude"), "CLAUDE_CODE_TMPDIR": r.Tmp,
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "CLAUDE_CODE_DISABLE_FEATURE_FLAGS": "1",
		"DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1", "DISABLE_AUTOUPDATER": "1", "DISABLE_UPDATES": "1",
		"ENABLE_CLAUDEAI_MCP_SERVERS": "false",
	})
	if got := prepare(t, r).Env; !maps.Equal(got, want) {
		t.Errorf("claude env %v", got)
	}
}

func TestVersion(t *testing.T) {
	for _, agent := range []string{"opencode", "claude"} {
		bin := map[string]string{"opencode": opencodeBin, "claude": claudeBin}[agent]
		if _, err := os.Stat(bin); err != nil {
			t.Logf("%s is not installed", agent)
			continue
		}
		if v, err := Version(agent); err != nil || strings.Count(v, ".") != 2 {
			t.Errorf("Version(%s) = %q, %v", agent, v, err)
		}
	}
	if v, err := Version("codex"); err == nil {
		t.Errorf("Version(codex) = %q", v)
	}
}
