# Design (§4–§7)

Part of the MVP plan in `../PLAN.md`. This file holds the architecture, the policy language, events
and traces, and the components.

Section numbers are shared across the plan's three files, so a reference such as §5.1 or §10.4
means the same place wherever it appears. §1–3, 8, 9, and 11–13 are in `../PLAN.md`, §4–7 are in
`design.md`, and §10 is in `evaluation.md`.

## 4. Architecture

### 4.1 The central idea: one pure decision function, several consumers

```
                    policy.yaml (+ presets)
                           │ load, validate, resolve
                           ▼
                   ┌────────────────┐
   event ─────────▶│ Decide(policy, │──▶ allow / deny + the rule that decided
                   │        event)  │
                   └────────────────┘
                     ▲     ▲     ▲
        offline check│     │     │compile to Seatbelt profile + proxy rules
        explain, lint│     │     │(must agree with Decide; tested)
        generate,    │     │
        suggest      │  conformance tests
                     │
              trace.jsonl  ◀── observe mode / enforce mode (real agent runs)
```

- **Events** are normalized records of what a process did or tried to do (§6).
- **`Decide`** is a pure function with no I/O. It is the single definition of what a policy means.
- **Traces** are recorded events from real runs. Because `Decide` is pure, any policy can be
  checked against any trace instantly. This is what makes the evaluation affordable: agent runs
  are slow, rate-limited, and vary run to run; offline checks are instant and repeatable.
- **The Seatbelt backend compiles** the policy into a profile. A conformance suite proves the
  compiled profile and `Decide` give the same answer, so offline results can be trusted.

### 4.2 Modes

| Mode | What the sandbox does | Output |
|------|-----------------------|--------|
| **observe** | Allows and reports everything, with three exceptions. Network is forced through the proxy, which allows and records every host. The sensitive list (§7.4) stays denied. Writes are allowed only inside the workspace, `${tmp}`, and the directories given with `--allow-write`; any other write is denied and recorded. Observe is permissive, not unguarded: it runs a real agent on the owner's real machine. | Trace of what the agent used, and of what it tried to write elsewhere |
| **enforce** | Deny by default. Allows what the policy allows, except the sensitive list, which stays denied whatever the policy says (§5.1, rule 11). | Trace of denials (and optionally allows) |
| **offline** | Nothing runs. `Decide` is applied to recorded traces. | Would-deny lists, metrics |

Network is proxy-only in observe mode for two reasons: Seatbelt cannot report hostnames, and
clients that ignore proxy settings should fail during observation, not later under enforcement.

Writes are guarded in observe mode because nothing else stands between an auto-approved agent and
the owner's files, and a weak free model is the likeliest to do something odd. A denied write is
still an observation: it shows what the agent wanted. It can also change what the agent does
next, so when a run needs a wider area, widen it on purpose with `--allow-write`, enter that in
the ledger, and observe again.

Observe mode also withholds the two system services that name the account's own temporary directory.
Apple's `mktemp` would use that directory and fail, while under a policy it uses `TMPDIR`.

### 4.3 Process model

`asbx` is a supervisor. For observe and enforce it: resolves the policy, starts the proxy on a
random loopback port, starts the log collector and waits until it is live, writes the profile,
starts the command under `sandbox-exec` with the terminal inherited (agents are interactive TUIs),
forwards signals, waits, drains the log, writes the trace, and exits with the command's exit code.
Each run gets a random tag so concurrent runs do not mix.

## 5. Policy language v0

This is the starting hypothesis. Changing it in response to evidence is expected; record each
change and its reason in `docs/FINDINGS.md`.

```yaml
version: 0
description: Claude Code working on a Go module

extends:                 # presets, merged in order; this file is applied on top
  - base                 # OS runtime every process needs
  - toolchain/go

filesystem:
  read:                  # file contents and directory listings
    - ${workspace}/**
    - ~/.gitconfig
  write:                 # create, modify, delete, rename. Implies read
    - ${workspace}/**
    - ${tmp}/**
  deny:                  # beats every allow, from this file or any preset
    - ${workspace}/.env
    - ~/.ssh/**
  deny_write:            # may be read, never changed (added after the first recordings)
    - ~/.claude/settings.json
  not_needed:            # asked for by programs that do without (rule 15)
    - ~/go/pkg/**

network:
  allow:                 # host or host:port. Port defaults to 443
    - api.anthropic.com
    - "*.githubusercontent.com"   # subdomains only, not the apex
    - localhost:8080              # loopback is direct; everything else goes via the proxy
  deny:
    - telemetry.example.com

exec:
  default: allow         # allow | deny. With deny, only `allow` entries may be executed
  allow: []
  deny:
    - /usr/bin/osascript

env:
  pass: [PATH, HOME, USER, SHELL, TERM, LANG, TMPDIR, ANTHROPIC_API_KEY]   # all others dropped
  set:
    GOFLAGS: -mod=mod

home:
  mode: real             # real | throwaway (§5.1, rule 14)
  copy_in: []            # with throwaway: files copied in from the real home before the run

packages:                # dependencies only through a package proxy (added with pkgwarden in mind)
  proxy: http://127.0.0.1:8080   # allows its host and port, to connect only
  registries: {}                 # one URL per ecosystem: npm, pypi, rubygems, go, cargo
```

`packages` adds rules of its own when the policy is resolved, so `Decide`, the Seatbelt profile,
and the proxy see them like any other: an allow, to connect only, for the host and port of each
URL, and a deny on every port for the public registries of the five ecosystems
(`docs/policy-reference.md`). Deny beats allow, so a preset that lists a registry no longer opens
it. The client settings that `asbx` adds to the environment are a convenience; a client left alone
asks its public registry and is refused. The option's value comes from the policy files and from
`--package-proxy` on the command line, never from the workspace (§5.1, rule 13).

The example shows the language for the eventual product. It is not a policy to run during
development, where §12.1 applies and no paid provider key is ever passed to an agent.

### 5.1 Semantics (each one needs unit tests)

1. **Deny by default** for file reads, file writes, and network. `exec.default` is explicit. Only
   variables named in `env.pass` or `env.set` reach the agent.
2. **Deny beats allow**, whatever the order and wherever the rule came from. A preset cannot be
   used to weaken a deny, and v0 has no "allow inside a deny". The one bend is the built-in guarded
   list (`docs/policy-reference.md`, "The guarded list"): a wildcard that spans one of its places
   does not open it, and only a rule that names the place does. A deny that somebody wrote still
   beats that rule.
3. **Write implies read.**
4. **Patterns** are absolute after expansion. Variables: `~`, `${workspace}`, `${tmp}`,
   `${state}` (a directory for the caches of this workspace's sandboxed runs), and `${realhome}`
   (rule 14). `*` matches within one path segment, `**` matches any number of
   segments, and `dir/**` covers `dir` itself and everything under it. Relative paths and unknown
   variables are errors.
5. **Paths are canonical on both sides.** Rule patterns are symlink-resolved when the policy is
   loaded (resolve the longest existing prefix), and event paths are recorded resolved. On macOS
   `/tmp`, `/var`, and `/etc` are symlinks into `/private`.
6. **Metadata is not controlled in v0.** `stat` and path traversal are allowed everywhere by the
   backend, because programs break without them. This leaks file names, sizes, and times. Record
   how much it matters.
7. **Network** entries are exact hosts, `*.suffix` wildcards, or literal IPs. A bare `*` is legal
   but is a lint error. IP literals are denied unless listed as literals. Non-loopback traffic only
   works for clients that honor proxy environment variables.
8. **Presets are ordinary policy files** embedded in the binary. `extends` also accepts a relative
   file path. `asbx policy show --resolved` prints the merged policy with the origin of each rule.
9. **Parsing is strict.** Unknown keys, wrong types, and bad patterns are errors that name the
   line and column. Error quality is part of what is being evaluated.
10. **The policy file protects itself.** `asbx run` always denies writes to the policy file in use
    and to any file it extends, so an agent cannot edit its own rules for the next run.
11. **There is a floor.** The sensitive list (§7.4) is denied in every mode. Because deny beats
    allow, no policy, preset, or overlay can grant through it, and the MVP has no override. Each
    time the floor stops a task, record what was blocked and how else the task could have been
    done. That record is data for Q7, not a defect to engineer around.
12. **Overlays last one run.** `asbx run --overlay FILE` merges extra policy files for that run
    only, under the same rules, and never writes them back. An overlay is how an exception can be
    granted without becoming permanent.
13. **No policy is loaded implicitly.** `asbx run` uses the files named on its command line and
    nothing else. A policy file found in a workspace is untrusted input: a cloned repository must
    not be able to bring its own permissions.
14. **A throwaway home.** With `home.mode: throwaway`, `asbx` creates an empty directory, copies
    in the `copy_in` files, points `HOME` and the config, data, state, and cache variables at it,
    and resolves `~` in rules to it. The real home is then denied unless a rule names it through
    `${realhome}`. A program that finds the home directory without consulting `HOME` will reach
    for the real one and be denied; record which programs do. This is an experiment arm (§10.4)
    and is off by default.
15. **`not_needed` explains a denial and causes none.** It names paths and services that programs ask
    for and do without. Deny, the floor, and every allow go before it. Presets use it for what their
    settings make unnecessary, such as Go's shared stores once `GOPATH` points into `${state}`.

### 5.2 What does not fit the vocabulary

Seatbelt also controls things with no natural cross-platform name: Mach service lookups, sysctl,
IOKit, POSIX shared memory, signals, pseudo-terminals, Unix-domain sockets. The rule for v0:

- If it can be said in the policy vocabulary, it belongs in a preset, never hard-coded in the
  backend. The `base` preset holds the file reads every process needs.
- If it cannot, it goes in the backend's fixed **baseline** profile, which is not configurable.
  Keep it minimal and list its contents in the docs.
- An escape hatch exists for the cases the baseline should not grant to everyone:

  ```yaml
  platform:
    macos:
      mach_lookup: [com.apple.SecurityServer]
      raw_sbpl: |
        (allow ipc-posix-shm-read-data (ipc-posix-name "example"))
  ```

  **Every use of `platform` is a finding** for Q1: count them and say what vocabulary would have
  made them unnecessary.

### 5.3 Open design questions to settle with evidence

- Should file reads be deny-by-default, or allow-by-default with a deny list? Deny-by-default is
  the v0 choice because reading secrets is the main exfiltration risk. Measure what it costs in
  policy size. Prior art is split: `sandbox-runtime` allows reads by default and takes a deny
  list, while greywall denies reads by default (§11.9).
- Is `exec` control worth its cost? Children inherit the sandbox, and any allowed interpreter can
  run anything, so it is defense in depth at best.
- How should Unix-domain sockets be expressed? The Docker socket and the ssh-agent socket are
  effectively escape hatches and must not be reachable by default.
- How should local listening ports (OAuth callbacks, dev servers, MCP servers) be expressed?
- Is "allow inside a deny" needed in practice?
- Who may change which layer? An owner's floor, a user's policy, and a project's policy have
  three different authors. v0 has one file plus overlays. Say what the product needs.

## 6. Events and traces

One event is one distinct thing a process did or was denied:

| Field | Meaning |
|-------|---------|
| `kind` | `fs.read`, `fs.write`, `fs.meta`, `net.connect`, `net.listen`, `proc.exec`, or `platform` |
| `target` | Canonical path, `host:port`, or for `platform` the raw operation and its argument |
| `verdict` | `allow` or `deny`: what the sandbox did when this was recorded |
| `proc`, `pid` | Process name and id as reported by the kernel |
| `raw_op` | Backend operation name, such as `file-read-data` or `mach-lookup` |
| `count` | Occurrences after aggregation. Treat as a lower bound |

A trace is a JSONL file. The first line is a header: schema version, mode, backend, OS version,
executable path, the agent's name and version, the model id or the script that drove it, the
`asbx` commit, the resolved values of `~`, `${workspace}`, and `${tmp}`, the policy hash if any,
start and end time, exit code. Every other line is an aggregated event, in first-seen order.

Requirements:

- **Aggregate while collecting.** A real session produces far more raw lines than distinct events.
  Do not store raw lines by default.
- **Never record** file contents, environment variable values, or command arguments (prompts and
  secrets live there). Record the executable path only. Environment variable *names* are fine.
- **Parse log lines per operation.** The argument format varies: a path, `path:<path>`,
  `remote:*:443`, a sysctl name, a Mach service name. Decode the JSON; do not pattern-match the raw
  ndjson, where slashes are escaped. Keep anything unparsed as a `platform` event with the raw text.
- **Keep traces re-derivable.** Store what was observed: `raw_op`, its argument, the verdict, the
  process. Derive `kind` and `target` with a pure function when a trace is read. When that mapping
  changes, old traces must still load. Recording is slow and rate-limited; re-deriving is instant.
- **Hold the agent still.** Pin the agent's version for the whole experiment and switch off its
  self-update. If the version changes anyway, the header shows it: record the same two tasks
  before and after, and report the new exceptions as caused by the upgrade. Upgrades are one more
  source of exception creep, and that deserves a number.
- Traces live under `runs/`, which is gitignored: they contain paths from the owner's machine.
  Fixtures committed for tests must be synthetic, or scrubbed so that no real home-directory path
  remains.

## 7. Components

### 7.1 Repository layout (suggested; adjust if a better shape appears)

```
cmd/asbx/                   CLI entry point
internal/policy/            types, strict YAML loading, variable expansion, preset merge,
                            the glob implementation, Decide, explain
internal/event/             event type, trace reader/writer, aggregation
internal/backend/           backend interface (platform-neutral)
internal/backend/seatbelt/  profile compiler, baseline, launcher, log collector  (darwin only)
internal/netproxy/          HTTP and CONNECT proxy, recording and enforcing
internal/scriptedmodel/     local stand-in for a model provider (§7.6)
internal/generate/          trace → policy, and denials → suggested additions
internal/lint/              breadth warnings, invariants
internal/eval/              scenarios, runner, metrics
presets/                    embedded preset policies
eval/                       scenario definitions, fixture projects, success checks
cmd/fakeagent/              scripted stand-in for an agent (§7.5)
PLAN.md                     this plan: purpose, milestones, delivery, risks, rules
docs/                       design.md, evaluation.md, policy-reference.md, FINDINGS.md,
                            exception-ledger.jsonl
runs/                       local traces (gitignored)
spike/                      M0 throwaway code, deleted once enforce lands (it has been)
Makefile                    `check` and `integration` gates (§9.3)
```

### 7.2 Constraints

- `internal/policy`, `internal/event`, `internal/generate`, and `internal/lint` import nothing
  platform-specific and do no I/O beyond reading the files they are given. `GOOS=linux go build
  ./...` must pass at every milestone. That one command is the cheap proof that the Linux door is
  still open.
- **One glob implementation.** Parse a pattern once into a small AST and derive both the Go
  matcher used by `Decide` and the Seatbelt filter (`literal`, `subpath`, or `regex`) from it. Two
  separate implementations will drift, and the drift is a security bug. Keep generated regexes to a
  conservative subset: literals, `[^/]*`, `.*`, anchors.
- **Escape every string that goes into a profile.** A path containing `"` or `)` must not be able
  to inject rules. Test this.
- Few dependencies. The YAML library must reject unknown fields and report line and column;
  `github.com/goccy/go-yaml` does both. `golang.org/x/net/publicsuffix` is useful for grouping
  hosts. The standard library is enough for the proxy and the CLI.
- No commits exist yet and no module path is fixed. Agree on the module path with the owner, or
  use one that is trivial to rename.

### 7.3 Command line

The current commands and flags are in [cli.md](cli.md).

```
asbx observe [--workspace DIR] [--allow-write PATH...] [--out DIR] [--anonymous] -- <command...>
asbx run [--policy FILE] [--overlay FILE...] [--package-proxy URL] [--workspace DIR] [--out DIR] [--log denied|actions|all] [--report-allows] -- <command...>
                                                                    # without --policy: the preset default, and presets picked from the command
                                                                    # --report-allows means --log all

asbx policy check    --policy FILE [--invariants FILE] <trace...>   # offline; non-zero exit on a would-deny
asbx policy usage    --policy FILE <trace...>                       # which rules can go, which one trace needs
asbx policy explain  --policy FILE <kind> <target>                  # which rule decides, and why
asbx policy show     --policy FILE --resolved                       # merged policy with rule origins
asbx policy compile  --policy FILE [--log LEVEL]                    # print the Seatbelt profile
asbx policy generate [--extends PRESET...] [--package-proxy URL] <trace...>   # draft policy + review notes; picks fitting presets
asbx policy suggest  --policy FILE <trace...>                       # additions for recorded denials
asbx policy lint     [--overlay FILE] FILE                          # a policy, or a policy with a one-run grant
asbx policy describe --policy FILE                                  # the policy in plain words, for an agent to read

asbx trace summary <trace>                                          # compact, human- and LLM-readable
asbx log [--follow] [--verdict allow|deny] [--kind KIND]... [--proc NAME] [--watched] [--hosts] DIR|FILE
                                                                    # the access log of a run, in time order, printed harmlessly

asbx-eval list|run|status|report -matrix FILE -out DIR              # batches of agent runs, and their means
asbx-eval parta      [-extends PRESET,...] [-orders N]              # §10.4 Part A, offline
asbx-eval authors    -agent A -project P -author W -start FILE      # §10.4 Part B, under enforcement
asbx-eval ledger     LEDGER...                                      # an author's ledger, kinds computed anew
```

`--anonymous` hides the listings that would tell a hosted model whose machine this is or what is
installed on it. `asbx-eval` is for the experiment and not part of the product.

When a run ends with denials, `asbx run` prints them grouped and deduplicated, with the exact
`asbx policy suggest` command to run next. That message is the main authoring feedback loop, so
its clarity matters.

Three details exist to resist exception creep (§1.3), and each is part of what gets evaluated:

- **Run output separates two kinds of denial:** denied by an explicit rule (someone decided), and
  not covered by any rule (nobody has decided yet). Only the second kind asks for the author's
  attention. A known-harmless denial can be settled once with an explicit deny rule.
- **Every suggestion is labelled** with its lint severity, whether it widens an existing rule, and
  how many of the given traces need it. The narrowest addition is offered first. A directory that was
  refused is also offered with what is in it, because the trace cannot show the files behind it.
- **`usage` is the way policies shrink.** A trace *needs* a rule if removing the rule would change
  at least one decision for that trace. Rules needed by no trace are candidates for removal; rules
  needed by exactly one are candidates for an overlay. `usage` reports; it never edits.

A program that looks into many unrelated places is searching (`internal/generate/search.go`). What
only it read goes to the review notes, picks no preset, and is one line in the report of a run.

### 7.4 The sensitive list

One built-in list of path patterns, used in four places: denied in observe mode, denied in
enforce mode as the floor (§5.1, rule 11), never proposed by `generate` or `suggest` (they go to
review notes with the evidence instead), and the default invariants for lint. Start with: ssh
keys and config, cloud provider credentials (`~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.kube`),
`~/.gnupg`, `~/.netrc`, `~/.docker/config.json`,
password-manager and browser profile directories, shell history, shell startup files (write),
`~/Library/LaunchAgents` (write), `.env` and `.env.local` files, and in any git repository the `hooks` directory
and the `config` file (write), because what is planted there runs later outside the sandbox.
Keychain files were first meant to be flagged for review only, because agents may legitimately
store their own credentials there (§11.4). The list now holds `~/Library/Keychains/**`, so they are
part of the floor.

Keep the list short and defensible. A floor that blocks ordinary work will be the first thing
people ask to remove, and §10.4 measures exactly that cost.

### 7.5 The fake agent

A small Go program that reads a script of operations (`read PATH`, `write PATH`, `rename A B`,
`exec CMD`, `http URL`, `connect HOST:PORT`, `listen PORT`) and prints one JSON result per
operation: succeeded, or failed with which error. It serves as:

- the subject of every integration test, so the whole pipeline is testable with no model calls and
  no cost;
- the probe for conformance tests (§8, M3).

Tests that need `sandbox-exec` are darwin-only and must skip, with a clear message, when the
sandbox cannot be applied, for example because the test runner is itself sandboxed.

### 7.6 The scripted model

A small local server that stands in for a model provider. An agent is pointed at it instead of at
its real provider. For each task it replies from a script: a fixed sequence of assistant turns,
each one a piece of text or a tool call. The agent's own harness then carries out those tool calls
for real, so the trace is the true footprint of that agent binary doing that work, with no model
anywhere.

What it buys:

- **Any agent at zero cost,** Claude Code included, because no request ever reaches a provider.
- **No rate limits,** so the corpus for §10.4 can be recorded as often as needed.
- **Deterministic runs.** Whatever differs between two runs comes from the harness, which is
  exactly the noise floor that Part A of §10.4 needs.

What it must do:

- Speak the API dialect each agent expects. Start with the one `opencode` uses for a custom
  provider, then the one Claude Code uses. Implement only what those two clients need, streaming
  included if they insist on it.
- Answer every request. Agents also call a model for titles, summaries, and checks. Give those a
  short canned reply, so that nothing can fall through to a real provider.
- Take task scripts written once in neutral steps (read a file, write a file, run a command, say
  something) and translate each step into the tool call of the agent being driven. Where a
  free-model run of the task exists, derive the script from the tool calls that run made, so the
  scripts reflect what a model did and not only what we imagine.
- Listen on loopback. The run's profile allows that one port directly, in observe and in enforce.

What it cannot show: what a model would choose to do, and how a model reacts when something is
denied. A script does not adapt; under enforcement a denied step just fails. So scripted runs
carry the footprint questions (Q1, Q2, Q4, Q5, and Part A of Q7), and free-model runs on
`opencode` carry the questions about behavior: whether real model choices touch things the
scripts missed, and how an agent copes with denial.

The terms on which Claude Code may run against this server are in §12.1.
