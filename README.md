# agent-sandbox

`asbx` runs a command, usually a coding agent such as Claude Code or opencode, inside a macOS
sandbox. A YAML policy says what the command may read, write, run, and reach on the network, and
everything else is denied. `asbx` can also record what a command does, draft a policy from the
recording, and log what each run tried to reach and what was decided.

A coding agent that runs commands on your machine can read your keys, change files outside the
project, or plant something that runs later, by accident or because a file or a web page told it
to. `asbx` puts the operating system between the agent and those things, and aims for a policy
short enough for a person to read.

**Status: an experiment, macOS only.** This is an MVP, built to find out whether a usable policy
can be created for a real agent; what it measured is in [docs/FINDINGS.md](docs/FINDINGS.md).
There are no releases, and the policy language is at version 0. This build refuses the API hosts
of paid model providers and keeps their keys out of every run, so an agent can work under it only
with a free hosted model or a local one. Claude Code has been run under it only against a local
scripted stand-in for a model.

## What it protects, and what it does not

- **Deny by default.** File reads, file writes, and network connections are denied unless a rule
  allows them. Only the environment variables that the policy names reach the command.
- **A sensitive list that no rule can open:** SSH and GPG keys, cloud and tool credentials,
  keychains, password managers, browser profiles, shell history, `.env` and `.env.local` files,
  and the sockets of Docker, key agents, terminal servers, and editors. Shell startup files,
  `~/Library/LaunchAgents`, `~/.gitconfig`, and git hooks and config can be read but not written,
  because what is planted there runs later, outside the sandbox.
- **A guarded list that only a rule naming the place opens:** credentials that a task sometimes
  needs (`~/.config/gh`, `~/.npmrc`), the logins of agents, personal folders such as `~/Documents`,
  and, for writing, places whose contents run later: programs on `PATH`, package stores, and agent
  settings. A rule for `~/**` does not open `~/.config/gh`; a rule for `~/.config/gh/**` does.
- **Nothing in the workspace decides the policy.** `asbx run` uses only the files named on its
  command line, and a run cannot change its own policy files, its trace and log, or `asbx`.
- **The network by host name.** Every connection to another machine goes through a proxy that
  `asbx` starts, which allows only the hosts the policy lists, and requires the TLS handshake of a
  tunnel to name its host, so an allowed host's address does not lead to another site served
  there. Names that lead to this machine or the local network are refused unless the policy lists
  the address.
- **Other processes.** Starting or scripting apps and submitting launchd jobs fail, and the
  terminals of other windows open at the start are denied.

What it does not protect against:

- Data can leave through any host the policy allows.
- Inside the workspace the agent may do anything, including writing scripts that you run later.
- HTTPS is not inspected: rules name hosts, not URLs. A program that ignores `HTTPS_PROXY` cannot
  reach other machines at all.
- File names, sizes, and times are visible everywhere; only contents are controlled.
- Known holes of medium severity, among them: a terminal window opened after the run started can be
  read by the run, a run can read the environment of your launchd services, and an agent can leave
  a bare git repository that runs a command when you use git there outside the sandbox (run
  `git config --global safe.bareRepository explicit` once).
- An attacker who targets this tool, and flaws in Seatbelt or the kernel, are out of scope.

Every gap, with its severity and the reason it stays, is under
[Known gaps](docs/policy-reference.md#known-gaps).

## Requirements

- macOS. Enforcement uses Seatbelt (`/usr/bin/sandbox-exec`) and reads the kernel's reports from
  the system log; neither needs root. Developed and tested on macOS 27 on Apple silicon only. The
  code builds for Linux, but there is no Linux backend.
- Go 1.27.5 or later, to build.
- Seatbelt sandboxes do not nest: `asbx` does not work inside another sandbox, and an agent's own
  sandbox has to be switched off under it.

## Build

```sh
git clone https://github.com/pogao/agent-sandbox.git
cd agent-sandbox
make build                      # go build -o bin/ ./cmd/...
export PATH="$PWD/bin:$PATH"
```

This builds `bin/asbx`, plus `bin/asbx-eval` and `bin/fakeagent` for the evaluation and the tests.
There is no install step. `asbx help` lists every command with its flags.

## Quick start

Make a workspace with a file to read and a fake secret:

```sh
mkdir /tmp/asbx-demo && cd /tmp/asbx-demo
echo 'hello from the workspace' > notes.txt
echo 'API_TOKEN=not-a-real-token' > .env
```

The current directory is the workspace. Without `--policy`, `asbx run` uses the built-in default:
a throwaway home, writes only in the workspace, and no host beyond what its presets allow. `--out`
names the directory for the run's trace and access log (by default `runs/<date-time>` in the
current directory). `asbx` writes its own lines to standard error and exits with the command's exit
code.

```console
$ asbx run --out runs/cat -- cat notes.txt
asbx: no --policy, so the built-in default with no preset for the agent: a throwaway home, and writes only in the workspace. /private/tmp/asbx-demo/runs/cat/default-policy.yaml holds it
hello from the workspace
asbx: nothing is left to decide. If the work did not get done, record the command once with asbx observe, on content you trust.
asbx: 0 entries in the access log, 0 of them denied: /private/tmp/asbx-demo/runs/cat/access.jsonl
```

`.env` files are on the sensitive list, even in the workspace:

```console
$ asbx run --out runs/env -- cat .env
asbx: no --policy, so the built-in default with no preset for the agent: a throwaway home, and writes only in the workspace. /private/tmp/asbx-demo/runs/env/default-policy.yaml holds it
cat: .env: Operation not permitted
asbx: 1 on the built-in sensitive list (no policy can allow it):
  fs.read     ${workspace}/.env  (cat)
...
asbx: the command failed. 75 environment variables were kept from it; asbx trace summary /private/tmp/asbx-demo/runs/env/trace.jsonl names them
asbx: 1 entries in the access log, 1 of them denied: /private/tmp/asbx-demo/runs/env/access.jsonl
```

The default reaches no host. The second line is the proxy's refusal, as curl prints it:

```console
$ asbx run --out runs/web -- curl -sS http://example.com
asbx: no --policy, so the built-in default with no preset for the agent: a throwaway home, and writes only in the workspace. /private/tmp/asbx-demo/runs/web/default-policy.yaml holds it
asbx: example.com:80 is not allowed by the sandbox policy (network.allow)
asbx: 1 not covered by any rule (nobody has decided yet):
  net.connect example.com:80
...
asbx: if it did not, see what rules would allow them:
  asbx policy suggest --policy /private/tmp/asbx-demo/runs/web/default-policy.yaml /private/tmp/asbx-demo/runs/web/trace.jsonl
asbx: 11 entries in the access log, 11 of them denied: /private/tmp/asbx-demo/runs/web/access.jsonl
```

The access log says what the run tried and which rule decided:

```console
$ asbx log --kind net runs/web
asbx: log of an enforce run at level denied, started 2027-01-02 05:21:43 +0000
asbx: workspace /private/tmp/asbx-demo, home /private/tmp/asbx-home-2439917563 (the account's: ${realhome}), temp /private/tmp/asbx-3217911606, policy e2559558d46c9341
05:21:43.634  DENY   net.http     example.com:80  (proxy-connect)  conn 1  GET http://example.com:80/  status 403  by no rule
asbx: ended 2027-01-02 05:21:43 +0000 with exit code 0; 11 entries, 11 of them denied
asbx: heartbeats: 35 sent, 0 lost; the kernel's reports came after 0.6 ms (median), 6.0 ms at most
```

`asbx policy suggest` turns refusals into rules on standard output, with review notes on standard
error, and changes no file. Pass the rules with `--overlay` to allow them for one run, or paste
them into a policy:

```console
$ asbx policy suggest --policy runs/web/default-policy.yaml runs/web/trace.jsonl > allow-web.yaml
...
$ cat allow-web.yaml
# Suggested additions. No file was changed. Each number is one decision; the narrowest option comes first.
# Paste what you accept into the policy, or pass this text to asbx run --overlay to accept it for one run.
version: 0

network:
  allow:
    # 1. severity low, a new rule, needed by 1 of 1 trace
    - example.com:80  # 1 event by proxy
$ asbx run --overlay allow-web.yaml --out runs/web2 -- curl -sS -o /dev/null -w '%{http_code}\n' http://example.com
asbx: no --policy, so the built-in default with no preset for the agent: a throwaway home, and writes only in the workspace. /private/tmp/asbx-demo/runs/web2/default-policy.yaml holds it
200
...
$ asbx log --hosts runs/web2
...
example.com:80  allowed 1, denied 0, sent 116 bytes, received 757 bytes
...
```

HTTPS works the same way. Every run gets a file of the roots the system trusts in `SSL_CERT_FILE`
and `GIT_SSL_CAINFO`, because the system service that would otherwise check a certificate
fetches addresses named in it, around the proxy, and the sandbox denies it
([Troubleshooting](docs/troubleshooting.md#a-program-cannot-check-a-tls-certificate)).

## A short tour

### Policies

Rules add up, deny beats allow wherever it comes from, and write includes read. `extends` starts
from presets: `base` (what every macOS process needs), `agent/claude`, `agent/opencode`,
`toolchain/go`, `toolchain/node`, `toolchain/uv`, `toolchain/git`, `toolchain/homebrew`, and
`toolchain/apple`. The parser is strict: an unknown key or a bad pattern is an error with its line
and column.

```yaml
version: 0
description: Read the project, write only in out/, reach example.com over HTTP.
extends: [base]
filesystem:
  read:  ["${workspace}/**", "~/**"]
  write: ["${workspace}/out/**"]
  deny:  ["${workspace}/secrets/**"]
network:
  allow: ["example.com:80"]
```

`asbx policy explain` names the rule that decides one access; `asbx policy lint` says how much a
policy gives away (the `~/**` is there on purpose):

```console
$ asbx policy explain --policy policy.yaml fs.write "$PWD/notes.txt"
deny  fs.write /private/tmp/asbx-demo/notes.txt
  no rule covers this, and what no rule covers is denied
$ asbx policy explain --policy policy.yaml fs.read ~/.ssh/id_ed25519
deny  fs.read ~/.ssh/id_ed25519
  built-in sensitive list: ~/.ssh/**. No policy can allow this.
$ asbx policy explain --policy policy.yaml fs.read ~/.config/gh/hosts.yml
deny  fs.read ~/.config/gh/hosts.yml
  built-in guarded list: ~/.config/gh/**. Only a rule that names this place allows it.
  on the built-in guarded list (credentials): a wider rule does not open it, only one that names it, such as ~/.config/gh/**
$ asbx policy lint policy.yaml
error    policy.yaml:5:30  filesystem.read ~/**  [broad-path]
    lets the agent read a whole home directory. Name the directory the task needs, such as ~/go/pkg/mod/**.
info     policy.yaml:5:30  filesystem.read ~/**  [partly-blocked]
    does not open what the built-in sensitive list holds inside it: ~/.ssh/**, ~/.aws/**, ~/.config/gcloud/** and 63 more. [...]
policy.yaml: 1 errors, 0 warnings, 1 notes; 42 rules, 5 of them outside presets
```

Run under it with `asbx run --policy policy.yaml -- COMMAND`. `--overlay FILE` adds a grant for
one run and is never written back. Every key is in [docs/policy-reference.md](docs/policy-reference.md).

### Record, draft, run

`asbx observe` runs a command with almost everything allowed and records what it did. It is not a
boundary, and says so. It still denies the sensitive list, the guarded list's credentials and
personal folders such as `~/Documents`, writes outside the workspace and the run's temporary
directory, and variables that look like secrets, but the rest of the disk is readable and every
public host reachable, so record a task you trust on code you wrote. For an agent that reads what
others wrote, start with `asbx run` and the built-in default instead, and `asbx policy suggest`.
`asbx policy generate` turns the recording into a draft built on the presets that fit.

```console
$ git init -q
$ asbx observe --out runs/rec -- git status --short
...
asbx: 31 distinct events, 0 of them denied, in /private/tmp/asbx-demo/runs/rec/trace.jsonl
$ asbx policy generate --out draft runs/rec/trace.jsonl
asbx: the recording fits these presets: base, toolchain/homebrew, toolchain/git. Name others with --extends
asbx: wrote policy.yaml (2 rules) and review.md to draft
$ cat draft/policy.yaml
# Draft from 1 trace of git, written by asbx policy generate.
# The comment on each entry is its evidence. Read the review notes too: they list what was left out.
version: 0
extends: [base, toolchain/homebrew, toolchain/git]  # picked by asbx; the review notes say why, and what each one grants

filesystem:
  read:
    - ${workspace}/**  # 6 events by git; the whole workspace
    - ~/.config/git/ignore  # 1 event by git
...
$ asbx run --policy draft/policy.yaml --out runs/git -- git status --short
...
asbx: nothing is left to decide. If the work did not get done, record the command once with asbx observe, on content you trust.
```

Here `git` is Homebrew's; with Apple's `/usr/bin/git` the draft picks `toolchain/apple` instead.
For an agent, record one harmless task that edits, builds, and tests with the project's everyday
commands; [Getting a policy](docs/policy-reference.md#getting-a-policy) walks through it.

### Running an agent

Put the agent's command after `--`. Without `--policy`, `asbx run` adds the preset of the agent the
command names (`agent/claude` or `agent/opencode`), and `toolchain/homebrew` if the program lies
under `/opt/homebrew`. The agent presets come from recorded runs of Claude Code 2.1 and opencode
2.6, and leave out the model provider's host: add it in a policy or an overlay (for opencode's free
hosted models, `opencode.ai`). Under the default an agent cannot sign in yet, because its login
stays in your real home. A policy with the real home lets the run read the agent's login and every
past transcript: `asbx policy lint` warns (`real-home-agent`), and `policy generate` writes the
warning at the top of a draft for an agent. In the real home the presets refuse what later sessions
of the agent load as instructions or run, and Claude Code's memory files and output styles are
watched. Other agents run too, without a preset of their own.

### The access log

Every run writes `access.jsonl` to its output directory: one line for each kernel report and each
request through the proxy, with its time and what decided it. It never holds file contents,
program arguments, environment values, or request bodies; for HTTPS it has only the host, the port,
and byte counts. `asbx log` prints it safely and filters it with `--verdict`, `--kind`, `--proc`,
`--hosts`, and `--follow`; `asbx run --log actions` or `--log all` adds allowed operations.
[The access log](docs/policy-reference.md#the-access-log) has the format and its own gaps.

### Packages only through a proxy

`packages.proxy` in a policy, or `asbx run --package-proxy URL`, lets package managers fetch only
through a package proxy such as [pkgwarden](https://github.com/pogao/pkgwarden). The run may
connect to the proxy, and the public registries of npm, PyPI, RubyGems, Go, and Cargo are denied on
every port, even where a preset allows them. `asbx` also points most clients at the proxy.

```yaml
version: 0
extends: [base, toolchain/node]   # toolchain/node allows registry.npmjs.org
packages:
  proxy: http://127.0.0.1:8080
```

```console
$ asbx policy explain --policy packages.yaml net.connect registry.npmjs.org:443
deny  net.connect registry.npmjs.org:443
  deny rule: packages registry.npmjs.org
  written at packages.yaml:4:10
  the public npm registry, closed because packages.proxy is set: npm packages come only through http://127.0.0.1:8080/npm/
```

A code host that the policy allows, such as `github.com`, is still a way around the proxy. Which
clients are set up, and how they were checked, is in
[the reference](docs/policy-reference.md#packagesproxy-packagesregistries).

### Other commands

| Command | What it does |
|---------|--------------|
| `asbx policy show --policy FILE --resolved` | The merged policy, each rule with the file and line it came from |
| `asbx policy compile --policy FILE` | Prints the Seatbelt profile |
| `asbx policy describe --policy FILE` | The policy in plain words, for an agent to read |
| `asbx policy check --policy FILE TRACE...` | Which recorded events the policy would deny; exits non-zero if any |
| `asbx policy usage --policy FILE TRACE...` | Which rules the recorded runs needed, and which none did |
| `asbx trace summary TRACE` | A short summary of a trace |

## How it works

```text
                  policy file + presets + overlays
                                │ resolve
            ┌───────────────────┼────────────────────────┐
            ▼                   ▼                        ▼
    Seatbelt profile    Decide(policy, event)    explain, check, usage,
            │                   │                generate, suggest (offline)
            ▼                   ▼
sandbox-exec ── command ──▶ proxy on 127.0.0.1 ──▶ allowed hosts
            │                   │
            └─ kernel reports ──┴─ proxy records ──▶ trace.jsonl, access.jsonl
```

`asbx` resolves the policy, compiles it into a Seatbelt profile, starts a filtering HTTP and
CONNECT proxy on a random loopback port, and runs the command under `sandbox-exec` with the
terminal passed through and the proxy variables set. The kernel enforces files, program starts,
loopback ports, and a deny on every other connection. Seatbelt cannot see host names, so the proxy
asks `Decide` about each host. `Decide` is a pure function, the one definition of what a policy
means, and the offline commands are built on it. A conformance suite runs a table of operations
through `Decide` and through a fake agent under the real sandbox, and fails where they disagree.
The kernel's reports and the proxy's records become the trace, for the policy tools, and the access
log, for people. [docs/design.md](docs/design.md) has the details.

## Documents

[docs/README.md](docs/README.md) lists every document. The main ones:

| Document | What it holds |
|----------|---------------|
| [docs/policy-reference.md](docs/policy-reference.md) | The policy language, presets, the sensitive and guarded lists, the package proxy, the access log, and the known gaps |
| [docs/design.md](docs/design.md) | Architecture, what a policy means, events and traces, components |
| [docs/FINDINGS.md](docs/FINDINGS.md) | What the experiment measured, and what it recommends |
| [docs/evaluation.md](docs/evaluation.md) | How it was measured: scenarios, metrics, thresholds |
| [docs/research-exceptions.md](docs/research-exceptions.md) | What users of other agent sandboxes ask to be allowed |

## Building and testing

```sh
make check         # gofmt, go vet, GOOS=linux go build ./..., go test ./...
make integration   # make build, then ASBX_INTEGRATION=1 go test -count=1 -run Integration ./...
```

`make check` is the gate for every change. `make integration` runs commands under the real
sandbox: the conformance table, escape probes, the access log's tests, and the evaluation's task
scripts. It needs a working `sandbox-exec` (the tests skip when they are themselves sandboxed) and
network access, because the task scripts build two fixture projects with Go and npm. Tests that
need a C compiler, or `opencode` and `claude` in `/opt/homebrew/bin` (run against the scripted
model), skip without them. The escape probes try, from inside the sandbox, to start an app, submit
a launchd job, and connect to the ssh-agent and Docker sockets without sending anything.

The tool is in `cmd/asbx/`, `internal/`, and `presets/`; the evaluation is in `cmd/asbx-eval/`,
`cmd/fakeagent/`, and `eval/`, with its own packages in `internal/`.

## Project status

The experiment asked whether a usable policy can be created for a real agent.
[docs/FINDINGS.md](docs/FINDINGS.md) answers yes, on one Mac, for two agents and two small projects:

- One unedited draft per agent and project, generated from a recording of a task that builds and
  tests, passed all ten tasks: 40 of 40 enforced runs with scripted agents. On 16 tasks written
  afterwards the same drafts passed 28 of 32 runs, and 30 of 32 after one round of fixes.
- Two thresholds were missed: on the later Go tasks new exceptions kept arriving past the sixth
  task, and a hasty author who started from a blank policy ended with about three times the rules
  of a careful one.
- Most runs were driven by a script, not a model, because the experiment could not cost money. No
  person took part, and large models, large projects, and other agents were not measured.

The findings recommend going on, with the product built around presets and the recording that
picks them. Expect the policy language and the commands' output to change.
