# Running agents

This page covers running a coding agent, or any other command, under `asbx run`: the built-in
default, the presets, what happens to the environment, and the agents that have presets of their
own. How to write a policy from a recording is in
[Writing and maintaining policies](writing-policies.md).

Two things about this build shape everything below:

- **It reaches a paid model provider only when you say so, for one run.** The proxy refuses the API
  hosts of Anthropic, OpenAI, Google, and other paid providers, whatever the policy says, and the
  credentials of those providers never reach the command. `asbx run --allow-paid-models` lifts that
  for one run, so that Claude Code and Codex can use your subscription
  ([below](#paid-models-with-your-subscription)). The list is in
  [Security model](security-model.md#money-paid-model-providers).
- **It runs on macOS only.**

The project's own tests and evaluation never give that flag and never call a paid provider. The
examples below check the policy side with plain commands instead of a real agent.

## The built-in default

Without `--policy`, `asbx run` builds the policy from presets:

1. always the preset `default`;
2. the preset `agent/NAME`, where NAME is the last part of the command, if such a preset exists:
   `asbx run -- claude ...` adds `agent/claude`, `asbx run -- opencode ...` adds `agent/opencode`,
   and `asbx run -- codex ...` adds `agent/codex`;
3. `toolchain/homebrew`, if the program, with its links resolved, lies below `/opt/homebrew/`.

Only the command counts. Nothing in the workspace picks a preset, and a program that lies inside the
workspace picks none at all.

`default` extends `base` and adds:

- a throwaway home (see [Concepts](concepts.md#the-throwaway-home)), with a git identity that `asbx`
  writes there; your own `~/.gitconfig` is not copied, because it can hold a token;
- writing in the workspace, `${workspace}/**`;
- `deny_write` for the files in the workspace that agents act on in later runs, whichever agent runs
  now: `.mcp.json`, `.claude/`, `opencode.json*`, `.opencode/`, `.codex/`, `.gemini/`, `.cursor/`, and
  `.vscode/mcp.json`.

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
| `agent/claude` | Claude Code, from recorded runs of version 2.1 with a scripted model | Reading `~/.zshrc`; writing `~/.claude/**` (its login file included) and its cache; `deny_write` for its MCP list, plugins, settings, hooks, agents, commands, skills, and `CLAUDE.md`, in the home and in the workspace; its own sockets in `${tmp}`; passing `CLAUDE_CONFIG_DIR`. No provider host |
| `agent/opencode` | opencode, from recorded runs of version 2.6 | Reading `~/.config/opencode/**`; writing its data and state below `~/.local` (its login file included); `deny_write` for `opencode.json*` and `.opencode/` in the workspace; `localhost:*` and `models.opencode.ai`; a cache in `${tmp}` so that no downloaded helper outlives the run. No provider host |
| `agent/codex` | Codex, from the source of version 0.180 and runs with a stand-in model | `CODEX_HOME` at `${state}/codex`, and writing there, except what Codex loads at its next start: settings, hooks, rules, skills, agents, plugins, themes, instructions, environments; `deny_write` for skills in `~/.agents` and the workspace's `.agents`, and for `.codex/` in the workspace. In a throwaway home `asbx` writes Codex's settings ([below](#codex)). No provider host |
| `login/claude` | Claude Code with your subscription, for `--allow-paid-models` | `CLAUDE_CODE_OAUTH_TOKEN` under `env.credentials`; `api.anthropic.com`; the switches for updates, telemetry, and error reporting |
| `login/codex` | Codex with your subscription, for `--allow-paid-models` | Writing the sign-in that `asbx` keeps, its temporary file, and its lock; `chatgpt.com` and `auth.openai.com` |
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
in your policy, or, for a paid one, the `login/` preset.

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

`asbx observe` is different: it passes its whole environment, because it records.

**Provider credentials never pass through `env.pass`**, in either mode, even when it names them, and
never reach `asbx observe`. Only `env.credentials` in a run given `--allow-paid-models` lets one in
([below](#paid-models-with-your-subscription)). `asbx` removes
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
asbx: record the command once with asbx observe, and give that trace to asbx policy suggest --policy ../local-model.yaml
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

Under the built-in default an agent cannot use your everyday login. It lives in your real home,
which a throwaway home hides; the keychain is closed (its files are on the sensitive list and its
system services are not allowed); and provider keys never pass through `env.pass`. Claude Code and
Codex get a login of their own instead, in a run given `--allow-paid-models`
([below](#paid-models-with-your-subscription)).

With a written policy and the real home, an agent preset names the agent's login file, which is on
the guarded list: `~/.claude/.credentials.json` for Claude Code, and
`~/.local/share/opencode/auth.json` for opencode. That only matters for a provider `asbx` does not
refuse.

## Paid models with your subscription

`asbx run --allow-paid-models` is for running Claude Code or Codex on your own subscription. It is
the only switch: no policy, preset, overlay, or environment variable does it, and `asbx observe`
does not take it. For that one run, a paid host is decided by the policy like any other host, and
the variables that `env.credentials` names pass from `asbx`'s environment. The `login/` presets hold
what each agent needs; give one in an overlay, or extend it in your policy. What this gives up is in
[Security model](security-model.md#with---allow-paid-models): the run holds the credential, and a
fooled agent can send it out through the provider's own host, where `asbx` cannot see.

Without the flag the same policy changes nothing: the host is refused and the credential kept out,
and the run says so.

### Claude Code

Make a token once, outside the sandbox, with `claude setup-token`. It needs a Pro, Max, Team, or
Enterprise plan, prints a token that is valid for a year, and stores it nowhere, so keep it where
you keep passwords. Give it to `asbx` in `CLAUDE_CODE_OAUTH_TOKEN`, and add `login/claude`:

```
$ cat ../claude-login.yaml
version: 0
extends: [login/claude]
$ export CLAUDE_CODE_OAUTH_TOKEN=...      # the token from claude setup-token
$ asbx run --allow-paid-models --overlay ../claude-login.yaml -- claude
```

Here `../bin/claude` is the stand-in from [below](#checking-an-agents-policy-without-the-agent), so
nothing reaches Anthropic, and the token is a made-up one:

```
$ asbx run --allow-paid-models --overlay ../claude-login.yaml --out ../out/claude-login -- ../bin/claude -c 'echo "token: ${CLAUDE_CODE_OAUTH_TOKEN:+set}"; echo "telemetry off: $DISABLE_TELEMETRY"'
asbx: --allow-paid-models: paid model hosts are open to this run where the policy allows them: api.anthropic.com
asbx: no --policy, so the built-in default with agent/claude: a throwaway home, and writes only in the workspace. /private/tmp/out/claude-login/default-policy.yaml holds it
asbx: the run gets the credentials CLAUDE_CODE_OAUTH_TOKEN from env.credentials
token: set
telemetry off: 1
...
$ asbx run --overlay ../claude-login.yaml --out ../out/claude-noflag -- ../bin/claude -c 'echo "token: ${CLAUDE_CODE_OAUTH_TOKEN:-none}"; curl -sS -o /dev/null https://api.anthropic.com/'
asbx: no --policy, so the built-in default with agent/claude: a throwaway home, and writes only in the workspace. /private/tmp/out/claude-noflag/default-policy.yaml holds it
asbx: env.credentials names CLAUDE_CODE_OAUTH_TOKEN, which this run does not get: credentials pass only with --allow-paid-models
token: none
curl: (56) CONNECT tunnel failed, response 403
asbx: REFUSED 1 attempts to reach paid model hosts: api.anthropic.com:443
...
```

`login/claude` allows `api.anthropic.com` and sets `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`,
`DISABLE_AUTOUPDATER`, `DISABLE_UPDATES`, `DISABLE_TELEMETRY`, and `DISABLE_ERROR_REPORTING`. What
was measured with Claude Code 2.1, a made-up token, and a stand-in model on loopback, the proxy
refusing every Anthropic host:

- Claude Code sends the token as a bearer token with `anthropic-beta: oauth-2025-04-20` to the
  model's address.
- In print mode (`claude -p`), a fresh throwaway home asks nothing: no sign-in, no onboarding, no
  question about trusting the folder. With the switches above it tried no host besides the model's;
  without them it also tried `api.anthropic.com` six times.
- Interactively, a fresh home shows the welcome screen and checks its connection to
  `api.anthropic.com` before anything else, and asked for `platform.claude.com` too, which
  `login/claude` does not allow. **Interactive Claude Code was not seen past that first connection
  check**, because the measurement cannot reach Anthropic; print mode was. Under a throwaway home every interactive run is a first start:
  Claude Code keeps what it learned in `~/.claude.json`, which `agent/claude` does not let a run
  write.

From Claude Code's documentation (looked up, not measured): the token takes precedence over a login
in the keychain, but `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_API_KEY`, and an `apiKeyHelper` take
precedence over it, so `login/claude` passes none of them. It cannot start Remote Control sessions
or fetch claude.ai connectors. The documentation
does not say how to revoke a token, nor exactly what it may do; to replace one, make a new one and
restart.

### Codex

Codex gets a sign-in of its own for sandboxed runs, never your everyday `~/.codex`. `asbx` keeps it in
`~/Library/Application Support/asbx/codex`. Sign in there once, outside the sandbox:

```
$ mkdir -p "$HOME/Library/Application Support/asbx/codex"
$ CODEX_HOME="$HOME/Library/Application Support/asbx/codex" codex login
```

`codex login` keeps the login in a file there unless a setting says otherwise
(`cli_auth_credentials_store`); if one does, add `-c cli_auth_credentials_store=file`, because a run
cannot reach the keychain. Then add `login/codex`:

```
$ cat ../codex-login.yaml
version: 0
extends: [login/codex]
$ asbx run --allow-paid-models --overlay ../codex-login.yaml -- codex
```

The built-in default adds `agent/codex`, whose `CODEX_HOME` is `${state}/codex`, in the throwaway
home. Before the command starts, `asbx`

- writes Codex's settings to `config.toml` there, which the run may not change: Codex's own sandbox
  off (`sandbox_mode = "danger-full-access"`), because it would start `sandbox-exec` inside `asbx`'s,
  which macOS refuses; no history; no update check, analytics, metrics, statsig, feedback, plugins,
  apps, background daemon, or web search; the workspace marked untrusted, so that Codex ignores the
  project's own `.codex/` settings, hooks, and exec policies, which would override all of these
  ([below](#the-projects-own-settings)); and the approval mode that Codex uses in a project it trusts
  (`approval_policy = "on-request"`), because in one it does not, it would ask before nearly every
  command. Give your own settings on Codex's command line after `--`: `codex -m MODEL` or
  `codex -c key=value`;
- with the flag and `login/codex`, links `CODEX_HOME/auth.json` to the kept sign-in. Codex reads the
  login through the link, and renews it through the link too: it writes a temporary `.auth-XXXXXX`
  beside the kept file, renames it over it, and locks `auth.json.lock`. `login/codex` lets the run
  write those three and nothing else there.

With the stand-in from [below](#checking-an-agents-policy-without-the-agent), before anyone signed
in:

```
$ asbx run --allow-paid-models --overlay ../codex-login.yaml --out ../out/codex-login -- ../bin/codex -c 'echo "CODEX_HOME=$CODEX_HOME"; ls "$CODEX_HOME"'
asbx: --allow-paid-models: paid model hosts are open to this run where the policy allows them: chatgpt.com, auth.openai.com
asbx: no --policy, so the built-in default with agent/codex: a throwaway home, and writes only in the workspace. /private/tmp/out/codex-login/default-policy.yaml holds it
asbx: no sign-in of Codex in ${realhome}/Library/Application Support/asbx/codex, so the run has none; sign in once, outside the sandbox: CODEX_HOME="$HOME/Library/Application Support/asbx/codex" codex login
CODEX_HOME=/private/tmp/asbx-home-68716941/Library/Caches/asbx/demo-bc817eb533c5/codex
config.toml
...
```

Once you have signed in, that line reads `asbx: the run has the sign-in of Codex in ${realhome}/Library/Application Support/asbx/codex, and may replace it`.

The kept directory, with `asbx`'s directory above it, `~/Library/Application Support/asbx`, is on
the [sensitive list](policy-reference.md#the-sensitive-list) of every run, so no run can make that
directory either, as a link that would lead your sign-in elsewhere. `asbx observe` cannot read it;
`policy suggest`, `policy generate`, and the lines at the end of a run never offer a rule for it; and
`home.copy_in` never copies it. A run given the flag opens it only to the rules that name something
in it, as `login/codex` does; a wider one, such as `${realhome}/Library/**`, opens nothing there. `asbx policy explain` says both what a run does
without the flag and what one with it would.

**What a run can leave there.** A run given the flag may write the three names above. Whatever it
leaves under one of them, a link, a directory, a pipe or other special file, or a second name (a hard
link) for the sign-in, or a link on the way to the directory from your home, no rule of a later run
follows it, with or without the flag, and that run does not get the sign-in; it names what it found
either way:

```
asbx: the sign-in of Codex in ${realhome}/Library/Application Support/asbx/codex is kept from this run, because ${realhome}/Library/Application Support/asbx/codex/auth.json is a link, which an earlier run may have left there; look at it and remove it, outside the sandbox, before you sign in again
```

The run that left it is told at its end:

```
asbx: WARNING: after the run, ${realhome}/Library/Application Support/asbx/codex/auth.json is a link; look at it and remove it, outside the sandbox, before you sign in again: codex login would write the sign-in through it
```

Remove it before you run `codex login`: that writes through a link, to wherever it leads.

**What a run can read of earlier runs.** Under a throwaway home, nothing: Codex keeps its sessions,
logs, and databases in `CODEX_HOME`, which goes with the home, and of the kept directory the run may
read only the login, its temporary file, and its lock, not whatever else `codex login` left there.
With the real home,
`${state}/codex` keeps the sessions of earlier runs of the same workspace; `codex exec --ephemeral`
writes none, and `asbx` writes no settings there.

**A run can replace the sign-in** with another account's, because Codex must be able to renew it.
Later runs would then send their work to that account. After a run that may write it, `asbx` reads
the login file as data (a regular file, no link followed, at most 1 MiB) and compares what names the
account and the user with what it read before the run: the account id that Codex sends, and the
account, user, and e-mail in the claims of both tokens. It warns when they differ, or the file is
gone:

```
asbx: WARNING: the sign-in of Codex in ${realhome}/Library/Application Support/asbx/codex names another account or user than before the run, in its account id or in what its tokens say; sign in again, outside the sandbox: CODEX_HOME="$HOME/Library/Application Support/asbx/codex" codex login
```

What that catches: another account's working sign-in put in its place, because the provider checks
the signatures of the tokens, so their claims name the account they belong to; a file that repeats
only the old account id, with another account's tokens; and a file that is gone or is no login. What
it does not catch: a file that copies this account's id and both tokens' claims, with another
account's renewal token beside them. Codex checks no signature, so it takes that file as this
account's until it renews the sign-in, when the access token runs out or is refused; from then on the
work goes to the other account, and `asbx` warns at the end of that run, not before. Nor does it
notice a copy of the sign-in that the run sent out ([Security model](security-model.md#with---allow-paid-models)).

What was measured with Codex 0.180.0 from npm, a made-up login, and a stand-in on loopback, the
proxy refusing every OpenAI host: the login is read and renewed through the link, with the kept
directory open only to `login/codex`'s rules; `codex exec` asks for no host besides the model's; the
interactive Codex asks at each start whether to open the folder, offers "Open restricted", which
saves nothing, opens it at one Enter, asks no more, and reaches the model; it asks for `raw.githubusercontent.com` at every
start, for an announcement it has no switch for, which is refused; and it logs `failed to install
system skills` at start, because the run may not write `skills/`. From the source: with a sign-in,
Codex talks to `chatgpt.com` for the model and the account, and to `auth.openai.com` to renew the
sign-in. Two runs at once share the sign-in and renew the same one; that was not tried.

### The project's own settings

In a project that Codex trusts, its `.codex/config.toml` overrides the settings that `asbx` writes,
except the provider's address and headers, which Codex takes from no project. Measured with Codex
0.180.0 and the stand-in, with a project file that set `sandbox_mode`, analytics, the reasoning
effort, the provider's address, and a header:

| Workspace | What the requests showed |
|-----------|--------------------------|
| trusted | Codex's sandbox `read-only`, analytics on, the project's reasoning effort; its address and header ignored, with a warning |
| untrusted, as `asbx` writes it now | `asbx`'s settings: sandbox off, analytics off, the default effort |
| untrusted, with `-c 'projects={"/path/to/project"={trust_level="trusted"}}'` on Codex's command line | the project's settings again |

Web search could not be measured: through a stand-in provider, Codex offered no search tool even
with `-c web_search=live`. From the source, `web_search` is not among the keys that Codex refuses to
take from a project, so a trusted project could turn it back on. In an untrusted project, Codex also ignores the
project's hooks and exec policies; its skills still load.

To use a project's settings for one run, pass them with `-c`, or trust the project on Codex's command
line as in the last row. The dotted form, `-c 'projects."/path/to/project".trust_level="trusted"'`,
had no effect in the measurement; from the source, Codex splits the key at every dot.

## Checking an agent's policy without the agent

The built-in default picks the agent preset from the last part of the command's name, so a harmless
program under the agent's name gets the agent's policy. A link to `/bin/sh` is enough:

```
$ ln -sf /bin/sh /private/tmp/bin/claude
$ ln -sf /bin/sh /private/tmp/bin/opencode
$ ln -sf /bin/sh /private/tmp/bin/codex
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
  fs.write    ~/.claude/settings.json  (bash)  by filesystem.deny_write ~/.claude/settings*.json at preset:agent/claude:16:7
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

Without `--allow-paid-models`, Claude Code works only against a model endpoint on this machine, which
is what the project's own tests do with a scripted model: `ANTHROPIC_BASE_URL` on `127.0.0.1` and a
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
  written at preset:agent/opencode:20:7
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

There are presets for Claude Code, opencode, and Codex only. The default already keeps the workspace
settings of Gemini and Cursor (`.gemini/`, `.cursor/`) from being changed. For any other
agent, record it once with `asbx observe` on a harmless task and draft a policy with
`asbx policy generate`; see [Writing and maintaining policies](writing-policies.md).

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
loopback port of a local one, before using such a policy.

## Interactive use

`asbx` starts the command with your terminal attached, so interactive agents work. Signals that
reach `asbx` while the command runs (Ctrl-C, `SIGTERM`, `SIGHUP`, `SIGQUIT`) go to the command.
Terminals of other windows that exist when the run starts are denied to it; see the terminal gap in
[Security model](security-model.md#known-gaps).
