# Running agents

This page covers running a coding agent, or any other command, under `asbx run`: the built-in
default, the presets, what happens to the environment, and the agents that have presets of their
own. How to write a policy from a recording is in
[Writing and maintaining policies](writing-policies.md).

Two things about this build shape everything below:

- **It never reaches a paid model provider.** The proxy refuses the API hosts of Anthropic, OpenAI,
  Google, and other paid providers in every mode, whatever the policy says, and the credentials of
  those providers never reach the command. The list is in
  [Security model](security-model.md#money-paid-model-providers).
- **It runs on macOS only.**

So an agent that needs a paid provider cannot do its work under `asbx` as it stands. The examples
below check the policy side with plain commands instead of a real agent.

## The built-in default

Without `--policy`, `asbx run` builds the policy from presets:

1. always the preset `default`;
2. the preset `agent/NAME`, where NAME is the last part of the command, if such a preset exists:
   `asbx run -- claude ...` adds `agent/claude`, and `asbx run -- opencode ...` adds
   `agent/opencode`;
3. `toolchain/homebrew`, if the program, with its links resolved, lies below `/opt/homebrew/`.

Only the command counts. Nothing in the workspace picks a preset, and a program that lies inside the
workspace picks none at all.

`default` extends `base` and adds:

- a throwaway home (see [Concepts](concepts.md#the-throwaway-home)), with a git identity that `asbx`
  writes there; your own `~/.gitconfig` is not copied, because it can hold a token;
- writing in the workspace, `${workspace}/**`;
- `deny_write` for the files in the workspace that agents act on in later runs, whichever agent runs
  now: `.mcp.json`, `.claude/`, `opencode.json*`, `.opencode/`, `.codex/`, `.gemini/`, `.cursor/`, and
  `.vscode/mcp.json`;
- `guard_write` for the files that editors and other tools act on by themselves, anywhere in the
  workspace: `.vscode/`, `.idea/`, `*.code-workspace`, `.envrc`, `.husky/`,
  `.pre-commit-config.yaml`, `.devcontainer/`, and `.devcontainer.json`. To let one run change one
  of them, name the file exactly in an overlay, as `filesystem: {write: ["${workspace}/.vscode/settings.json"]}`;
- `watch_write` for build files, CI workflows, and the instructions an agent reads in its next
  session, such as `Makefile`, `package.json`, `.github/workflows/`, `AGENTS.md`, and `CLAUDE.md`.
  They stay writable; the run's last line names those it changed, and `asbx log --watched` lists
  them. Read them before you run `make`, push, or start the agent again.

It reaches no host beyond what its presets allow. The first line of the run names what was chosen,
and `default-policy.yaml` in the output directory holds it.

### When the default is not enough

A run that failed for lack of something a preset covers says so. Here `go test` runs under the
default; Go's build cache would go into the home, which the default does not let it write:

```
$ cd /private/tmp/demo-go
$ asbx run --out ../out/default-go -- go test ./...
asbx: no --policy, so the built-in default with toolchain/homebrew: a throwaway home, and writes only in the workspace. /private/tmp/out/default-go/default-policy.yaml holds it
failed to initialize build cache at /private/tmp/asbx-home-1026282227/Library/Caches/go-build: mkdir /private/tmp/asbx-home-1026282227/Library: operation not permitted
asbx: 1 not covered by any rule (nobody has decided yet):
  fs.write    ~/Library  (go)
asbx: 1 denied that the policy or its presets list as not needed; ...
asbx: 2 system operations outside the policy language were denied too; most programs do without them
asbx: presets answer 1 of the 1 undecided ones, and what the next run would ask. Under extends, add: toolchain/go in /private/tmp/out/default-go/default-policy.yaml, and pass that file with --policy
asbx: to see what rules would allow the undecided ones:
  asbx policy suggest --policy /private/tmp/out/default-go/default-policy.yaml /private/tmp/out/default-go/trace.jsonl
asbx: 9 entries in the access log, 9 of them denied: /private/tmp/out/default-go/access.jsonl
```

There are two ways to follow that advice:

- **For good:** copy `default-policy.yaml` somewhere outside the output directory, add
  `toolchain/go` to its `extends`, and pass it with `--policy`.
- **For one run:** give the preset in an overlay. An overlay is an ordinary policy file, so it can
  extend presets:

  ```
  $ cat ../go-overlay.yaml
  version: 0
  extends: [toolchain/go]
  $ asbx run --overlay ../go-overlay.yaml --out ../out/default-go2 -- go test ./...
  asbx: no --policy, so the built-in default with toolchain/homebrew: a throwaway home, and writes only in the workspace. /private/tmp/out/default-go2/default-policy.yaml holds it
  ok  	example.com/demo	0.317s
  ...
  ```

With a throwaway home, `${state}` lies in that home too, so it is deleted with it, and Go downloads
its modules again on every run. A written policy with the real home keeps `${state}` in
`~/Library/Caches/asbx` between runs.

## The presets

Presets are ordinary policy files built into `asbx` (they live in `presets/` in the source). Name them
in `extends`. `asbx policy show --policy FILE --resolved` prints every rule a policy gets from them,
with the file and line each comes from.

| Preset | What it is for | What it adds, in short |
|--------|----------------|------------------------|
| `base` | What every process on macOS needs to start | Reading the system (`/usr`, `/bin`, `/System`, `/private/etc`, ...) and a few devices; writing `${tmp}` and the terminal; `exec.default: allow`; passing `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM`, `COLORTERM`, `LANG`, `LC_*`, `TZ`, `TMPDIR`. Lists the real home's global preference files as `not_needed` |
| `default` | The built-in default | See above |
| `agent/claude` | Claude Code, from recorded runs of version 2.1 with a scripted model; what later sessions load or run checked against the documents of 2.1.352 | Reading `~/.zshrc`; writing `~/.claude/**` (its login file included) and its cache; `deny_write` for what later sessions load or run: its MCP list, plugins, settings, hooks, agents, commands, skills, workflows, `rules/`, and the `.md` and `.sh` files at the top of `~/.claude` (`CLAUDE.md`, what it imports, the status-line script), and `.claude/` and `.mcp.json` in the workspace; `watch_write` for its memory files and output styles; its own sockets in `${tmp}`; passing `CLAUDE_CONFIG_DIR`. No provider host |
| `agent/opencode` | opencode, from recorded runs of version 2.6; what later sessions load or run checked against the documents of 2.7.0 | Reading `~/.config/opencode/**`; writing its data and state below `~/.local` (its login file included); `deny_write` for `~/.config/opencode/**` (its settings, instructions, agents, commands, skills, and plugins), the files of Claude Code that it loads (`~/.claude/CLAUDE.md`, `~/.claude/skills/`), `~/.agents/skills/`, and `opencode.json*` and `.opencode/` in the workspace; `localhost:*` and `models.opencode.ai`; a cache in `${tmp}` so that no downloaded helper outlives the run. No provider host |
| `toolchain/homebrew` | Programs installed by Homebrew on Apple silicon | Reading `/opt/homebrew/**`, except `/opt/homebrew/var/**`, which is denied |
| `toolchain/apple` | Apple's `git`, `make`, `cc`, and `python3` from the command line tools | Reading `/Library/Developer/CommandLineTools/**`; `DEVELOPER_DIR` pointing there |
| `toolchain/git` | Git with your settings | Reading `~/.gitconfig` |
| `toolchain/go` | Go and the public module proxy | Module and build stores in `${state}`; `proxy.golang.org`, `sum.golang.org` |
| `toolchain/node` | Node.js and the public npm registry | An npm cache in `${state}`; `registry.npmjs.org`; `localhost:*` for tests that start a server |
| `toolchain/uv` | uv and the public Python index | A uv cache in `${state}`; `pypi.org`, `files.pythonhosted.org`; no Python downloads. It also needs the preset for where its Python lives |

The toolchain presets move package stores into `${state}`, a directory per workspace below
`~/Library/Caches/asbx`, because a package manager trusts what lies in its store: a run that may write
`~/go/pkg/mod` could change a package that another project builds outside the sandbox. The reasons
are in [the reference](policy-reference.md#packages-and-build-caches).

The agent presets hold what the agent itself needs and no provider host. Add the host of your model
in your policy.

## The environment

Under `asbx run`, the command gets only what the policy names:

1. the variables named in `env.pass`, taken from `asbx`'s own environment (names may end in `*`);
2. for a policy with `packages.proxy`, the client settings that point package managers at the proxy
   (see [Package proxy](package-proxy.md));
3. the values in `env.set`, which have the last word;
4. what `asbx` adds for the run: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and their lowercase forms,
   all `http://127.0.0.1:PORT` of the run's proxy; `NO_PROXY=localhost,127.0.0.1,::1` and its
   lowercase form; `NODE_USE_ENV_PROXY=1`, without which Node's own `fetch` ignores the proxy;
   `TMPDIR`, the run's temporary directory; `TMPPREFIX`, where zsh keeps here-documents; and, unless
   the policy sets or passes them, `SSL_CERT_FILE` and `GIT_SSL_CAINFO`, which name a file of the
   roots the system trusts, so that curl, git, Go, and uv check certificates by themselves
   ([why](troubleshooting.md#a-program-cannot-check-a-tls-certificate));
5. with a throwaway home, `HOME` and `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`,
   `XDG_CACHE_HOME` point into it, unless `env.set` says otherwise.

`asbx observe` is different: it passes its environment, because it records, except the variables
whose names look like secrets or that point at a service outside the sandbox. It prints their names
once, and `--pass NAME` passes one.

**Provider credentials never pass**, in either mode, even when `env.pass` names them. `asbx` removes
every variable that starts with `ANTHROPIC_`, `OPENAI_`, `AZURE_OPENAI_`, `GEMINI_`,
`GOOGLE_GENERATIVE_AI_`, `VERTEX_`, `AWS_`, `OPENROUTER_`, `GROQ_`, `MISTRAL_`, `XAI_`, `DEEPSEEK_`,
`COHERE_`, `TOGETHER_`, `FIREWORKS_`, `PERPLEXITY_`, `CEREBRAS_`, `CLAUDE_CODE_USE_`, or `COPILOT_`, and
`GOOGLE_API_KEY`, `GOOGLE_APPLICATION_CREDENTIALS`, `CLAUDE_CODE_OAUTH_TOKEN`, `GITHUB_TOKEN`,
`GH_TOKEN`, and `OPENCODE_API_KEY`. The exceptions exist for a scripted model on this machine:
`ANTHROPIC_BASE_URL` when its host is `127.0.0.1`, `ANTHROPIC_AUTH_TOKEN` and `ANTHROPIC_API_KEY` when
their value is `dummy`, and the model names `ANTHROPIC_MODEL`, `ANTHROPIC_DEFAULT_HAIKU_MODEL`,
`ANTHROPIC_DEFAULT_SONNET_MODEL`, and `ANTHROPIC_DEFAULT_OPUS_MODEL`.

A run that fails after `asbx` kept variables from it says how many, and `asbx trace summary` names
them (names only; values are never recorded). This policy asks for three `ANTHROPIC_` variables:

```
$ cat ../local-model.yaml
version: 0
extends: [default, agent/claude]
network:
  allow: ["localhost:8765"]
env:
  pass: [ANTHROPIC_BASE_URL, ANTHROPIC_AUTH_TOKEN, ANTHROPIC_API_KEY]
$ ANTHROPIC_BASE_URL=http://127.0.0.1:8765 ANTHROPIC_AUTH_TOKEN=dummy ANTHROPIC_API_KEY=not-a-dummy-value OPENAI_API_KEY=x asbx run --policy ../local-model.yaml --out ../out/local-model -- ../bin/claude -c 'env | grep -E "^(ANTHROPIC|OPENAI)" | sort; exit 3'
ANTHROPIC_AUTH_TOKEN=dummy
ANTHROPIC_BASE_URL=http://127.0.0.1:8765
asbx: nothing here explains why the command failed. A program that checks a file before it opens it leaves no trace of the refusal.
asbx: record the command once with asbx observe, on content you trust, and give that trace to asbx policy suggest --policy ../local-model.yaml
asbx: the command failed. 2 environment variables were kept from it; asbx trace summary /private/tmp/out/local-model/trace.jsonl names them
asbx: 0 entries in the access log, 0 of them denied: /private/tmp/out/local-model/access.jsonl
$ asbx trace summary ../out/local-model/trace.jsonl | head -3
enforce run of /private/tmp/bin/claude, exit code 3, 217ms
~ = /private/tmp/asbx-home-3718963420, ${workspace} = /private/tmp/demo, ${tmp} = /private/tmp/asbx-3786535123
variables kept from the command: ANTHROPIC_API_KEY, OPENAI_API_KEY
```

The key that was not `dummy` was removed although `env.pass` names it, and `OPENAI_API_KEY` was
removed as well. (`../bin/claude` is a stand-in, explained below.)

`policy lint` warns about `env.pass` entries that look like secrets, and about variables that point
at a service outside the sandbox, such as `SSH_AUTH_SOCK` or `DOCKER_HOST`.

## Signing in

Under the built-in default an agent cannot sign in. Its login lives in your real home, which a
throwaway home hides; the keychain is closed (its files are on the sensitive list and its system
services are not allowed); and provider keys never pass. How an agent should get its model
credential under the default is not decided; see
[Security model](security-model.md#not-built-and-not-decided).

With a written policy and the real home, an agent preset names the agent's login file, which is on
the guarded list: `~/.claude/.credentials.json` for Claude Code, and
`~/.local/share/opencode/auth.json` for opencode. That only matters for a provider this build
does not refuse.

## Checking an agent's policy without the agent

The built-in default picks the agent preset from the last part of the command's name, so a harmless
program under the agent's name gets the agent's policy. A link to `/bin/sh` is enough:

```
$ ln -sf /bin/sh /private/tmp/bin/claude
$ ln -sf /bin/sh /private/tmp/bin/opencode
```

The links lie outside the workspace, because a program inside the workspace picks no preset. The
sandbox checks the program the link leads to, `/bin/sh`, which `base` can read.

### Claude Code

```
$ cd /private/tmp/demo
$ asbx run --out ../out/claude-check -- ../bin/claude -c 'mkdir -p ~/.claude/projects && echo ok > ~/.claude/projects/a.jsonl && echo wrote-projects; echo "{}" > ~/.claude/settings.json; echo "{}" > .mcp.json; curl -sS -o /dev/null https://api.anthropic.com/'
asbx: no --policy, so the built-in default with agent/claude: a throwaway home, and writes only in the workspace. /private/tmp/out/claude-check/default-policy.yaml holds it
wrote-projects
/private/tmp/bin/claude: /private/tmp/asbx-home-2410148750/.claude/settings.json: Operation not permitted
/private/tmp/bin/claude: .mcp.json: Operation not permitted
curl: (56) CONNECT tunnel failed, response 403
asbx: REFUSED 1 attempts to reach paid model hosts: api.anthropic.com:443
asbx: 2 denied by a rule (already decided):
  fs.write    ${workspace}/.mcp.json  (bash)  by filesystem.deny_write ${workspace}/.mcp.json at preset:default:16:7
  fs.write    ~/.claude/settings.json  (bash)  by filesystem.deny_write ~/.claude/settings*.json at preset:agent/claude:17:7
asbx: 1 on the built-in sensitive list (no policy can allow it):
  net.connect api.anthropic.com:443  a paid model provider
...
```

What this shows about the policy Claude Code gets:

- it may write its session data below `~/.claude`, in the throwaway home;
- it may not change its own settings there, nor `.mcp.json` in the workspace, so a run cannot leave
  instructions or servers for the next one;
- it cannot reach Anthropic: the proxy refuses the host before connecting anywhere, and `asbx` says
  so in capitals.

`asbx run -- claude` with the real program adds `toolchain/homebrew` when `claude` was installed by
Homebrew, because the program then lies below `/opt/homebrew`.

The only way this build lets Claude Code work is against a model endpoint on this machine, which is
what the project's own tests do with a scripted model: `ANTHROPIC_BASE_URL` on `127.0.0.1` and a
`dummy` key. A policy for that needs those variables in `env.pass` and the port in `network.allow`,
written as `localhost:PORT`, as in the `local-model.yaml` above. `localhost:*` would not do, because
it does not cover a port that another program already listens on.

### opencode

```
$ asbx run --out ../out/opencode-check -- ../bin/opencode -c 'echo "XDG_CACHE_HOME=$XDG_CACHE_HOME"; mkdir -p ~/.local/share/opencode && echo x > ~/.local/share/opencode/log && echo wrote-share; echo "{}" > opencode.json'
asbx: no --policy, so the built-in default with agent/opencode: a throwaway home, and writes only in the workspace. /private/tmp/out/opencode-check/default-policy.yaml holds it
XDG_CACHE_HOME=/private/tmp/asbx-1639591609/cache
wrote-share
/private/tmp/bin/opencode: opencode.json: Operation not permitted
asbx: 1 denied by a rule (already decided):
  fs.write    ${workspace}/opencode.json  (bash)  by filesystem.deny_write ${workspace}/opencode.json* at preset:default:18:7
...
```

The cache points into the run's temporary directory, which is removed after the run, and the
project's `opencode.json` cannot be changed. The hosts the preset allows:

```
$ asbx policy explain --policy ../out/opencode-check/default-policy.yaml net.connect models.opencode.ai
allow  net.connect models.opencode.ai:443
  allow rule: network.allow models.opencode.ai
  written at preset:agent/opencode:27:7
$ asbx policy explain --policy ../out/opencode-check/default-policy.yaml net.connect opencode.ai
deny  net.connect opencode.ai:443
  no rule covers this, and what no rule covers is denied
```

`opencode.ai` serves opencode's free models, and the default does not allow it. The project's
evaluation ran opencode on free models with policies that add it (`eval/policies/hosted/`):

```yaml
network:
  allow:
    - opencode.ai # serves the free models
```

A model served by LM Studio or another local server listens on a loopback port before the run
starts. `localhost:*` in `agent/opencode` does not cover such a port, so name it. Here a local web
server stands in for the model server:

```
$ asbx run --out ../out/busy -- ../bin/opencode -c 'curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:18555/'
...
curl: (7) Failed to connect to 127.0.0.1 port 18555 after 0 ms: Couldn't connect to server
000
asbx: 1 not covered by any rule (nobody has decided yet):
  net.connect localhost:18555  (curl)  another program is using this port, so localhost:* does not cover it
...
$ cat ../port.yaml
version: 0
network:
  allow: ["localhost:18555"]
$ asbx run --overlay ../port.yaml --out ../out/busy2 -- ../bin/opencode -c 'curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:18555/'
...
200
```

Loopback connections do not go through the proxy (`NO_PROXY` covers loopback), so the kernel decides
them from the profile.

### Other agents

There are presets for Claude Code and opencode only. The default already keeps the workspace settings
of Codex, Gemini, and Cursor (`.codex/`, `.gemini/`, `.cursor/`) from being changed. For any other
agent, start under the built-in default and let `asbx policy suggest` name what it was refused. Or
record it once with `asbx observe` on a harmless task in a repository you wrote, since observe is not
a boundary, and draft a policy with `asbx policy generate`; see [Writing and maintaining
policies](writing-policies.md).

## A policy for an agent and a project

The evaluation's policies are complete examples. This one ran Claude Code on a Go project
(`eval/policies/claude-goapp.yaml`):

```yaml
version: 0
description: claude on goapp, with everything reusable in presets.
extends: [base, toolchain/homebrew, toolchain/apple, toolchain/git, toolchain/go, agent/claude]
filesystem:
  write:
    - ${workspace}/**
```

It uses the real home, so the agent's settings in `~/.claude` apply. Add the host of the model, or the
loopback port of a local one, before using such a policy. `asbx policy lint` warns about it
(`real-home-agent`): the run can read the agent's login, `~/.claude/.credentials.json` when it is
not in the keychain, and the transcript of every past session in `~/.claude/projects/` and
`~/.claude/history.jsonl`, with what the files and commands of those sessions showed. Keep such a
policy for content you trust, or give the run a throwaway home. In the real home the preset refuses
the files that later sessions load as instructions or run, and lists every change to the memory files
and output styles when the run ends.

## Interactive use

`asbx` starts the command with your terminal attached, so interactive agents work. Signals that
reach `asbx` while the command runs (Ctrl-C, `SIGTERM`, `SIGHUP`, `SIGQUIT`) go to the command.
Terminals of other windows that exist when the run starts are denied to it; see the terminal gap in
[Security model](security-model.md#known-gaps).
