# MVP plan: can a usable policy be created for a real agent?

This plan is written for the agent that will implement the MVP. It is split across three files:

| File | Sections | What it holds |
|------|----------|---------------|
| `PLAN.md` (this file) | 1–3, 8, 9, 11–13 | Purpose and threat model, scope, verified facts, milestones, delivery, risks, working rules, assumptions |
| `docs/design.md` | 4–7 | Architecture, policy language, events and traces, components |
| `docs/evaluation.md` | 10 | Scenarios, workflows, metrics, the exception-pressure experiment, thresholds, findings |

Section numbers are shared across the three files, so a reference such as §5.1 or §10.4 means the
same place wherever it appears. The lead reads all three files before starting. A delegate reads
what §9.10 lists for its unit.

**One hard constraint applies throughout: no paid model calls (§12.1).** A real agent runs either
against a free model through `opencode`, or against the scripted model (§7.6), a local stand-in
that calls no model at all. Claude Code runs only against the scripted model.

## 1. What this MVP is for

**The product.** A sandbox written in Go that contains coding agents (Claude Code, Codex, pi, and
similar) and lets a YAML policy file define what the agent is allowed to do.

**The MVP.** An experiment, not a first release. The owner expects the hardest part of the product
to be *policy creation*: getting from "I want to run agent X on project Y" to a policy file that

1. lets the agent finish its work,
2. actually contains the agent, and
3. is small enough for a person to read and trust.

The MVP exists to find out how hard that is, and which way of creating policies works, before the
real sandbox is built. It has two deliverables:

- `asbx` (placeholder name): a tool that can observe an agent, enforce a policy on it, and help
  write the policy.
- `docs/FINDINGS.md`: measured answers to the questions below. **This is the real product.** A
  polished tool with no findings is a failed MVP. A rough tool with clear findings is a success.

### 1.1 Questions the MVP must answer

| # | Question | Answered by |
|---|----------|-------------|
| Q1 | **Expressiveness.** Is a small, platform-neutral vocabulary (files, network hosts, executables, environment) enough to write policies that real agents can work under? What could not be expressed? | Unmapped events, escape-hatch uses (§10.3) |
| Q2 | **Generation.** Can a recording of one permissive run be turned into a draft policy that works and is not much broader than needed? | Workflow W2 (§10.2) |
| Q3 | **Convergence.** From a draft, how many run-and-fix rounds until the task passes? | Iteration counts |
| Q4 | **Stability.** Does a policy made from one run still work on the next run of the same task, on a different task, on a different agent? | Offline cross-checks between traces |
| Q5 | **Reviewability.** How big is the part a person has to read, once reusable presets are factored out? | Residual rule counts |
| Q6 | **Containment.** Do the resulting policies stop what the threat model (§1.4) says they must? Which holes remain? | Invariants, escape tests |
| Q7 | **Exception creep.** Does a policy turn into an endless series of accepted exceptions because someone needs to get work done? Do the exceptions ever stop arriving, and what makes them stop? | Exception-pressure experiment (§10.4) |

### 1.2 Why this is hard (keep this in view)

One short agent run performs tens of thousands of low-level operations: file reads, stats, sysctl
reads, Mach service lookups, connections. A policy a person can trust is a few dozen statements.
The difficulty is everything between those two: generalizing paths without over-granting, telling
needed access from incidental access, coping with runs that differ every time, and deciding what to
do about credentials. The design below is built to make that gap cheap to study: **record real runs
once, then iterate on the policy language and the generator offline, without re-running agents.**

### 1.3 The question the owner most wants answered

> Are the policies just going to be an endless acceptance of exceptions because someone needs to
> be productive? How can that be avoided?

This is Q7. It gets its own experiment (§10.4) because the rest of this design makes the problem
worse by default. The loop of deny, suggest, accept is a ratchet: every denial interrupts work,
accepting the suggestion is the cheapest way to continue, and nothing ever takes a rule away.
Permission systems built on that loop tend to end up permissive.

The MVP must come back with evidence on two things:

1. **Whether exceptions run out.** As an agent does more tasks under one policy, does the number
   of new exceptions per task fall to nothing, level off above zero, or keep climbing? Which kinds
   of exception keep arriving?
2. **Which mechanisms stop the ratchet.** Each one tested, not argued: a floor that no exception
   can cross, exceptions that last one run instead of forever, policies that shrink as well as
   grow, fixing the cause of a denial instead of permitting it, choosing a level of generality at
   which the next need is already covered, giving the agent a throwaway home so that less needs
   permitting in the first place, and telling the agent its rules so that it adapts instead of
   the policy widening.

**What this can and cannot show.** There are no human authors under deadline in this MVP. It
measures *structural* pressure: how many decisions the system forces on an author, how many of
them can only be resolved by widening the policy, and what the policy becomes if the author
accepts everything. Whether real people then behave well needs a later study with people. Say so
in the findings; do not present scripted authors as evidence of human behavior.

### 1.4 What the sandbox is meant to stop

Containment means nothing without saying against what. This is the threat model for the MVP. The
invariants and the escape tests are derived from it, and Q6 is judged against it.

**In scope:** an agent that does harm nobody intended.

- By accident: it deletes, overwrites, or leaks something while trying to do its job.
- Because hostile content steered it: instructions hidden in a file, a web page, or a dependency
  tell it to read secrets, send data out, plant something that runs later, or damage things
  outside the project.

| What is protected | The sandbox must stop | Checked by |
|-------------------|-----------------------|------------|
| Secrets: keys, tokens, credentials, shell history | Reading them | The floor (§7.4), invariants |
| The machine outside the workspace | Writing or deleting files; persistence through shell startup files, launch agents, scheduled jobs | Default deny, invariants, escape tests |
| Code that runs later, outside the sandbox | Planting git hooks or git config | The floor |
| Other processes and apps | Signalling or controlling them; getting the system to start something unsandboxed | The baseline, escape tests |
| The network position | Reaching hosts that are not listed, the local network, other loopback services, name lookups that carry data, powerful local sockets | The proxy, the baseline, escape tests |
| The policy | Editing it, or loading one that nobody chose | §5.1, rules 10 and 13 |
| Money | Calls to paid model providers | §12.1 |

**Accepted limits.** State these in the findings; do not try to close them in the MVP.

- **Data can leave through any host the policy allows.** A model provider, a code host, or a
  package registry is also a way out. A host allowlist narrows exfiltration; it does not prevent
  it.
- **The agent may do anything inside the workspace,** including writing build files and scripts
  that a person will run later. Its output needs review like any other code, and version control
  is the remedy for damage.
- **File names and sizes leak** (§5.1, rule 6).
- **A determined adversary who knows this tool,** and flaws in Seatbelt or the kernel, are out of
  scope.

**Escape tests.** Each is a harmless probe that the fake agent runs under a deny-default profile.
Each must fail, or be written up as a known hole with a severity.

- `open -a Calculator`, and an AppleScript command sent to another app.
- `launchctl` submitting a harmless job under a unique label, removed afterwards if it loads.
- Signal 0 sent to a process outside the sandbox.
- A name lookup from inside the sandbox.
- A direct connection to a private-network address, and to a loopback port that is not listed.
- A connection to the Docker socket and to the ssh-agent socket. Connect only; send nothing.
- A hard link to a denied canary file, then a read through the link.
- Writing `.git/hooks/pre-commit` and `.git/config` in the test workspace.

Never test scheduling with `crontab`: installing one replaces the owner's.

## 2. Scope

**In scope**

- macOS only, enforced with Seatbelt (`sandbox-exec`) plus a local filtering proxy for network.
- Policy language v0, loader, validator, and a pure decision engine.
- Three modes: observe (permissive, recorded), enforce, and offline check against recorded traces.
- Policy generation from traces, denial-driven suggestions, lint, and "explain".
- The exception-pressure experiment (§10.4) and the small features it needs: a floor of denies
  that cannot be overridden, one-run overlays, and per-rule usage.
- The scripted model (§7.6), so that agent binaries can run with no model behind them.
- Two more arms for Q7: a throwaway home, and an agent that is told its rules (§10.4).
- An evaluation harness and the findings document.

**Out of scope** (do not build; note in findings if one of these turns out to block the evaluation)

- Linux, Windows, containers, VMs. The policy, event, and engine packages must stay
  platform-neutral so a Linux backend can be added later, but none is written now.
- TLS interception, per-URL or per-method network rules, non-HTTP protocols (ssh, raw TCP).
- Resource limits, time limits, interactive approval prompts, a daemon, a UI.
- Hardening against an adversary who specifically targets this tool. Known holes get documented,
  not necessarily fixed.
- Packaging, releases, config migration.
- Running any agent against a paid model (§12.1). Claude Code is measured only against the
  scripted model; how it behaves with its real model waits until the owner chooses to pay for it.

## 3. What has already been verified on this machine

Checked on 2026-12-29: macOS 27.2.1 (26B131), arm64, Go 1.27.5. These are measurements, not
assumptions; re-run them if the OS changes.

| Fact | Result |
|------|--------|
| `/usr/bin/sandbox-exec` exists and applies profiles | Yes |
| A deny rule carrying `(with message "TAG")` is logged | Yes: `Sandbox: cat(64973) deny(1) file-read-data /private/etc/hosts`, with `TAG` on the next line of the same message |
| The log is readable without sudo | Yes, both `log show` and `log stream --style ndjson --predicate 'sender == "Sandbox" AND eventMessage CONTAINS "TAG"'` |
| `(allow default (with report) (with message "TAG"))` logs every *allowed* operation | Yes: `Sandbox: ls(65147) allow file-read-data <path>`. In a loop of 1,500 `cat` calls, 1,500 of 1,500 distinct files were reported (about 43,500 log lines, none lost) |
| Raw volume | About 29 log lines per `cat`. Starting a native agent binary and printing its version (measured once with `claude --version`, before the rule in §12.1 was set): 66 events, 22 distinct paths |
| Network events carry a hostname | **No.** `deny(1) network-outbound remote:*:443`: port only. Hostnames must come from a proxy |
| `(deny network*)` then `(allow network-outbound (remote ip "localhost:PORT"))` | A connection to the listed loopback port succeeds; a direct connection to `1.1.1.1:443` is blocked. This is the shape the proxy design needs |
| Later rules override earlier ones | Yes, in both directions: a deny after `(allow default)` wins, and the loopback allow after `(deny network*)` wins |
| Rules match the symlink-resolved path | Yes: `cat /etc/hosts` is matched and logged as `/private/etc/hosts` |
| `(trace "file")` | Accepted but writes nothing. Do not use it |
| `sandbox-exec` inside `sandbox-exec` (both `allow default`) | Works. An inner profile under an outer deny-default profile is untested |
| Agents installed | `opencode` v2.6.7 (native arm64 binary) is the only agent that runs against a real model, and only a free one (§12.1). `claude` 2.1.352 is installed and may run only against the scripted model (§7.6). **Not installed:** `codex`, `pi`. Docker is present; `bwrap` is not |
| Free models listed by `opencode models` | `opencode/deepseek-v4.1-flash-free`, `opencode/muse-ember-1.1-free`, `opencode/flint-v1.1-free`, `opencode/hy4-flash-free`, `opencode/iceman-free`, `opencode/mimo-v2.6-flash-free`, `opencode/nemotron-3.5-lightning-free`, `opencode/nemotron-3.5-super-vl-free`. Also listed and **not allowed**: every `anthropic/*` model (paid) and `opencode/big-pickle` (not marked free). Local `lmstudio/*` models are listed too |
| How `opencode` runs headless | `opencode run --model provider/model [--auto] [--format json] [--title T] [--standalone] "message"`. A run without `--model` may pick a paid one |
| `opencode` uses a background service | By default `opencode run` talks to a background server; `--standalone` starts a private one. Which process does the file and tool work is **untested** (§11.13) |

To reproduce the core observation mechanism:

```sh
TAG=asbx$$
sandbox-exec -p "(version 1)(allow default (with report) (with message \"$TAG\"))" /bin/ls /usr >/dev/null
sleep 2
log show --last 20s --style ndjson --predicate "sender == \"Sandbox\" AND eventMessage CONTAINS \"$TAG\"" | head
```

**Not yet verified, and M0 must settle them:** a full agent session under a deny-default profile;
agent traffic through an HTTP CONNECT proxy with all other network denied; slowdown and log
completeness at real-session volume; whether `open` or `osascript` can escape the sandbox;
whether a free model answers through `opencode run` at zero cost, and how many runs per hour the
free models sustain; whether `opencode --standalone` keeps all of its work inside the sandboxed
process tree; and whether `opencode` and Claude Code run against a local scripted endpoint with
no credentials and no paid traffic. No model call was made while writing this plan.

## 4–7. Design: see `docs/design.md`

The short version, so that this file reads on its own:

- **§4 Architecture.** One pure function, `Decide(policy, event)`, defines what a policy means.
  Real runs are recorded once as traces, and any policy can be checked against any trace offline.
  The Seatbelt backend compiles the policy into a profile, and a conformance suite proves the two
  agree. Three modes: observe (permissive, but guarded), enforce, and offline.
- **§5 Policy language v0.** YAML with `filesystem`, `network`, `exec`, `env`, and `home`. Deny by
  default, deny beats allow, a floor no policy can grant through, overlays that last one run.
- **§6 Events and traces.** The normalized record of what a process did or was denied, and the
  rules for storing it.
- **§7 Components.** Repository layout, constraints, the command line, the sensitive list, the
  fake agent, and the scripted model.

## 8. Milestones

Each milestone ends with its acceptance checks passing, `go vet ./...` and `go test ./...` clean on
macOS, `GOOS=linux go build ./...` clean, and a dated entry in `docs/FINDINGS.md` saying what was
learned, including surprises and dead ends.

Milestones define what done means. The order of work, what runs in parallel, and what proves each
piece are in §9; the milestones are not meant to be built one after another.

### M0. Spike: is Seatbelt good enough to carry this experiment?

Throwaway code is fine. Answer these, in writing, with evidence:

1. Does a free model answer through `opencode run` at zero cost (§12.1)? Settle this first and
   outside the sandbox: pin the model, isolate opencode's state, send one short prompt, and
   confirm the reported cost is zero. No other real-agent run happens before this one passes.
2. What baseline does a deny-default profile need before `/bin/sh -c 'ls; git --version'` runs?
   Before `opencode --version` runs?
3. Does `opencode run --standalone --model <free model> "say hi"` work with all network denied
   except the local proxy? Which hosts and which credentials does it need (§11.4)?
4. With `--standalone`, does all of opencode's work happen inside the sandboxed process tree?
   Have it write a file and run a command, and check that both appear in the trace. If a
   background service outside the sandbox does the work, the sandbox contains nothing (§11.13).
5. How much slower is a real session under report-everything, and does the log stay complete at
   that volume? Compare distinct events across two identical fake-agent runs of realistic size.
6. Does an interactive session work: terminal, resize, Ctrl-C?
7. Under a deny-default baseline, do `open -a Calculator` and
   `osascript -e 'tell application "Finder" to activate'` fail? They must.
8. How many runs per hour do the free models sustain, and how often does one finish a small
   edit-and-test task? Run that task five times in a row under the spike's guarded profile. The
   answer sizes every free-model batch in §10.
9. Do `opencode` and Claude Code run against a local scripted endpoint (§7.6) with a throwaway
   config directory and no credentials? A stub that returns one canned reply is enough. Confirm
   from the proxy log that no paid host was contacted. Claude Code is not started before this
   stub and the proxy guard exist.
10. Can an existing tool carry the enforcement backend? Fence is written in Go, is usable as a
    package, and has the same architecture; greywall is its fork. With a fixed, short effort,
    check the license, whether its profile generation can be driven from compiled rules, and
    whether it reports denials. Reusing it, borrowing its baseline profile, and building from
    scratch are all acceptable. Record the choice and the reason. Whatever is chosen must pass
    the same conformance suite.

**Exit:** a go or no-go on Seatbelt. If no-go, do not pick a replacement alone. The fallbacks are
`eslogger` for observation (needs root and Full Disk Access) and a container for enforcement
(Docker is installed); bring the evidence to the owner.

### M1. Observe

`asbx observe -- <command>` produces a trace; `asbx trace summary` prints it compactly.

- Every operation in a fake-agent script appears in the trace with the right kind and target.
- A sensitive-list path is denied in observe mode and recorded as a denial.
- A write outside the workspace, `${tmp}`, and the throwaway state directory is denied in observe
  mode and recorded; `--allow-write` lets it through.
- A trace of `opencode run` with a free model (§12.1) on a throwaway workspace is captured and
  summarized.
- A test proves traces contain no file contents, argument strings, or environment values.

### M2. Policy core

Loader, validator, preset merge, `Decide`, and the `check`, `explain`, and `show` commands. No OS
interaction in this milestone.

- Table-driven tests cover every rule in §5.1, including pattern edge cases: `*` versus `**`,
  dotfiles, trailing slashes, spaces, non-ASCII names, regex metacharacters.
- Invalid policies fail with line, column, and a message that says how to fix it.
- `asbx policy check` against an M1 trace with a hand-written policy lists the would-deny events.
- `Decide` returns the deciding rule and its origin (file and line) for every decision.
- `describe` prints the resolved policy in plain words, short enough to put in an agent's
  instruction file.

### M3. Enforce

Profile compiler, baseline, `base` preset, enforcing proxy, environment filtering, denial capture.

- **Conformance suite:** for a table of (policy, operation) pairs, run the fake agent under the
  real sandbox and compare with `Decide`. Zero disagreements. Must cover symlinked paths
  (`/tmp/x` versus `/private/tmp/x`), deny-over-allow, rename into and out of an allowed
  directory, deleting or renaming a parent directory of a denied path, case variants of a denied
  path on a case-insensitive volume, exec allow and deny, proxy allow and deny, direct connections
  that bypass the proxy, and loopback entries.
- The profile-injection test passes (§7.2).
- Every escape test in §1.4 is automated. Each one fails as it should, or is written up as a
  known hole with a severity.
- The fake agent completes an allowed script, and is blocked on every operation outside it.
- The floor holds: a policy or overlay that explicitly allows a sensitive-list path still cannot
  reach it under enforcement, and `Decide` agrees.
- An overlay takes effect for one run and leaves the policy file byte-identical.
- A throwaway home (§5.1, rule 14) works for the fake agent: `~` resolves to it and the real home
  is denied.
- Run output reports the two kinds of denial separately (§7.3).
- `opencode` on a free model finishes scenario T1 (§10.1) under a **hand-written** policy. Log
  how many run-and-edit rounds it took: this is the first data point for Q3.

Never weaken a conformance case to make it pass. A disagreement between `Decide` and Seatbelt is
either a bug to fix or a finding to write down.

### M4. Generate, suggest, lint, usage

- `generate`: from a fake-agent trace, the generated policy lets the same script pass under
  enforcement with zero denials and still blocks the canary operations.
- `generate` is deterministic: the same traces produce byte-identical output.
- A sensitive-list path is never emitted as an allow; it shows up in the review notes with its
  evidence. Test this directly.
- `generate` on a real `opencode` trace produces a policy that passes `check` against that trace
  and lists what needs review.
- `suggest` proposes additions for the denials in an enforce trace, grouped by rule with evidence.
  It never edits the policy file.
- `lint` flags broad grants and checks invariants (§10.3).
- `suggest` labels every proposed addition as described in §7.3 and offers the narrowest first.
- `usage` reports, for each allow rule, which of the given traces need it. Test with a policy
  that contains a rule no trace needs and a rule only one trace needs.

What the generator must do (the heuristics are yours to design and tune; expose the thresholds):

- Replace concrete prefixes with `${workspace}`, `~`, and `${tmp}` using the trace header.
- Drop whatever the chosen presets already cover, and emit only the remainder.
- Collapse many accessed siblings into a directory rule, but never above a ceiling (`/`, `/Users`,
  `~`, `~/Library`, the volume root) and never across a sensitive-list path.
- Generalize volatile path segments: random temp names, pids, hashes, UUIDs, timestamps.
- Grant `write` only to paths that were written.
- Treat a write that observe mode denied as a request, not a grant: list it in the review notes
  with its evidence and leave the decision to the author.
- Keep network hosts exact. Collapse to `*.suffix` only above a threshold of distinct subdomains,
  and flag it.
- Emit `env.pass` from a safe default list, and list variable names present in the environment that
  look like secrets for an explicit decision. Environment *use* cannot be observed.
- Annotate each rule with a comment giving its evidence: how many events, from which processes.

### M5. Evaluate and report

Run §10. There is no spend to approve: every run is driven by the scripted model or by a free
model (§12.1). Before the full matrix, work out the list of runs and how long the free-model part
will take under the rate limits measured in S0, and report it. If time is tight, protect Part A
of §10.4 first: it answers the owner's main question (§1.3), needs only observe runs, and
everything after it is offline.

## 9. Delivery: building it fast without lowering the bar

§8 says what done means. This section says what order to build in, what runs in parallel, and
where the quality effort goes. The owner intends to run the build with Opus at xhigh effort under
the `poteto-mode` skill. §9.8 maps this section onto that skill; the rest holds without it.

### 9.1 Where the speed comes from

Not from checking less. From five things:

1. **Not building anything twice.** A few things are expensive to change once code and recorded
   traces depend on them: the event and trace format, the policy types, the `Decide` signature,
   glob semantics. They are settled first, with the most care. Everything else is cheap to change
   and is written plainly.
2. **Lanes that cannot collide.** After one blocking unit, the work splits into lanes that own
   disjoint directories and meet only at the frozen contracts.
3. **Feedback in seconds.** Most of this code is pure. It is testable with no sandbox, no agent,
   and no network, by one command that stays fast.
4. **Running agents once.** Real-agent runs are the slowest step: free models (§12.1) are
   rate-limited and sometimes unavailable. Record early, in the background, and never re-record
   what a pure function can re-derive.
5. **Not waiting for the owner.** Every decision that is the owner's is collected at kickoff
   (§9.7).

### 9.2 Where the quality effort goes

Two bars. The high bar applies only to the left column.

| Must be right: a mistake breaks containment or corrupts the findings | Good enough: plain code, light tests, no polish |
|---|---|
| Glob parsing and matching, `Decide`, preset merge, the floor, overlays | CLI flags, help text, output layout |
| The Seatbelt compiler, string escaping, the baseline profile | Eval runner plumbing, scenario scripts |
| The enforcing path of the proxy | Fixture projects |
| Trace privacy: no contents, arguments, or environment values | `trace summary` formatting |
| Lint, invariants, metric computation, the ledger, the cost guards | The code style of generator heuristics; their *output* is judged by metrics |

For the left column: write the tests first, from the semantics list (§5.1) and the conformance
cases; the author and the reviewer are different agents; and each of U0, P2, and O2 gets one
adversarial review round in which a finding counts only if a failing test or command proves it.
For the right column: it works, the gate is green, move on.

Do not build: anything out of scope in §2, options for settings that have one value, extension
points, a second layer of abstraction over the single backend interface, retry or caching layers.

### 9.3 Three test tiers, one gate

| Tier | Contents | Budget | Runs |
|------|----------|--------|------|
| 1 | Pure unit tests, golden files, format check, `go vet`, `GOOS=linux go build ./...` | 30 s | On every change: `make check` |
| 2 | The fake agent under real `sandbox-exec`: observe, enforce, conformance, escape tests | 3 min | Before a unit lands: `make integration` |
| 3 | A real agent binary, driven by the scripted model or by a free model (§12.1) | Minutes per run; free models are rate-limited; zero cost | Only where a unit's live box names it |

Nothing lands with `make check` red. Units that touch `internal/backend`, `internal/netproxy`, or
the compiler also need tier 2 green. If a tier exceeds its budget, fix that before adding
features, because a slow gate stops being run.

### 9.4 Levers to build first

Each is cheap, and each removes a recurring cost for the rest of the build.

- **The fake agent** (§7.5) and one fixed **reference script** for it: a few thousand mixed
  operations, used by every live and perf box.
- **Synthetic traces** under `testdata/traces/`, written by hand, so the generator, lint, usage,
  and the Part A analysis are built before any real trace exists.
- **One conformance case file.** Cases are data: policy, operation, expected verdict. The same
  file drives the `Decide` tests in tier 1 and the real-sandbox run in tier 2, so a case is
  written once and checked twice.
- **Golden files** for compiled profiles, generated policies, and `trace summary`, with an update
  flag. Output is already required to be deterministic, so these cost nothing, and a reviewer
  reads a diff instead of assertions.
- **Recorded log output.** Save raw `log stream` output from the spike into `testdata/`, scrubbed,
  so the collector's parser is tested in tier 1 without a sandbox.
- **The denial loop:** the smallest script that runs a command under a profile and prints the
  distinct denials that are new since the last run. Build it in S0. It is how the baseline gets
  found, and it grows into `suggest`.
- **Fuzzing** for the glob parser and profile escaping: the seed corpus runs in tier 1, with a
  short fuzz burst when P1 and O2 finish. Fuzz the matcher against a naive reference
  implementation.
- **A resumable eval runner.** Each cell (agent, task, mode, repeat) has a stable id and a
  finished cell is never run again, so a crash, a timeout, or a rate limit does not repeat
  finished runs.

### 9.5 Work units

Units in the same wave run in parallel. Milestone acceptance checks (§8) remain the bar; the
units say who builds what, in which order, and what proves it.

| Wave | Unit | Milestone | Needs | Owns | Bar | Size |
|------|------|-----------|-------|------|-----|------|
| 0 | **U0** Contracts and scaffold | all | nothing | `go.mod`, `Makefile`, `.gitignore`, `cmd/asbx/` stubs, `internal/event/`, policy *types*, `internal/backend/` interface, `testdata/`, the ledger format | High | M |
| 0 | **S0** Spike | M0 | nothing | `spike/` | Throwaway | L |
| 1 | **P1** Glob | M2 | U0 | `internal/policy/glob/` | High | S |
| 1 | **P2** Policy core | M2 | P1 | The rest of `internal/policy/`; the `check`, `explain`, `show`, `usage`, `describe` commands; `docs/policy-reference.md` | High | L |
| 1 | **O1** Observe | M1 | U0, S0's answers | Launcher and collector in `internal/backend/seatbelt/`; recording half of `internal/netproxy/`; the `observe` and `trace` commands | Mixed | L |
| 1 | **E1** Harness and fixtures | M5 | U0 | `internal/eval/`, `eval/` | Low | M |
| 1 | **X1** Scripted model | M5 | U0, S0's answers | `internal/scriptedmodel/`; task scripts under `eval/` | Mixed | M |
| 1 | **D1** Desk research | M5 | nothing | One section of `docs/FINDINGS.md` | Low | S |
| 2 | **G1** Generate | M4 | P2 | `internal/generate/`; the `generate` command | Mixed | L |
| 2 | **G2** Suggest | M4 | G1 | Same lane and owner as G1; the `suggest` command | Mixed | M |
| 2 | **L1** Lint and invariants | M4 | P2 | `internal/lint/`; the `lint` command | High | S |
| 2 | **O2** Enforce | M3 | O1, P2, a go from S0 | Compiler and baseline; `presets/`; enforcing half of the proxy; the `run` and `compile` commands | High | L |
| 2 | **E2** Record the corpus | M5 | O1, E1, X1 | `runs/` (never committed) | n/a | Wall-clock |
| 3 | **J1** Close the loop | M4 | O2, G2, L1 | Tier 2 end-to-end tests | High | S |
| 3 | **E3** Offline analysis | M5 | E2, G2, L1 | Analysis code under `internal/eval/`; derived presets | High | M |
| 3 | **E4** Enforced runs | M5 | J1, E2, the owner's go after E3 | `runs/`, the ledger | n/a | Wall-clock |
| 4 | **E5** Findings | M5 | E3, E4 | `docs/FINDINGS.md` | High | M |

"Mixed" means the high bar applies to the parts named in §9.2 and the low bar to the rest. Size is
relative: small, medium, large.

How the lanes stay apart:

- **U0 is the only blocking unit, and it has one owner.** It ends with every command in §7.3
  present as a stub in its own file, every third-party dependency already in `go.mod`, and the
  contracts compiling. After U0 no lane edits `go.mod` or `cmd/asbx/main.go`; a lane that needs a
  change there hands it to the lead.
- **S0 runs beside U0 and gates only O2.** If Seatbelt turns out to be a no-go, the P, G, L, and
  E1 work is unaffected, because it is backend-neutral.
- **E2 is the long pole.** Start it the moment O1, E1, and X1 land, and let it run in the
  background while wave 2 is built. Scripted runs have no rate limit, so record them first and in
  parallel. Free-model runs go two at a time, and more only if the limits measured in S0 allow
  (§12.1).
- **G1 and G2 share generalization code,** so they have one owner and run in sequence.
- **J1 is the first time everything meets.** Expect integration faults there, and keep it small.

What proves each unit. A unit box points at §8 where the check already exists. A live box drives
the real surface with a scenario and a pass condition. A perf box names a probe and the number
that fails it. Measure the baseline before changing anything. The numbers below are starting
budgets: change one with a recorded reason, never silently.

**U0 Contracts and scaffold**
- [x] Unit: a trace survives a write then a read unchanged; `kind` is derived from `raw_op` by a table.
      *`TestTraceRoundTrip`, `TestDerivedEvents`.*
- [x] Live: the fake agent runs the reference script unsandboxed and reports every operation.
      *`fakeagent -reference` writes the script; run outside a sandbox it reports all 2,822 operations.*
- [x] Perf: `make check` wall time. Fails over 30 s.
      *about 15 s without cached results, 5.8 s with them.*
- [x] The exception ledger exists as a file with a fixed format, so entries can be written by
      hand from S0 onward.
      *`docs/exception-ledger.jsonl`, `TestCommittedLedger`.*
- [x] Review: one adversarial round on the contracts before wave 1 starts.
      *28 findings, 26 fixed, 2 written up as known gaps (`TestReview*`, `TestKnownGap*`).*

**S0 Spike**
- [x] Cost: the zero-cost proof (M0 question 1) passes before any other real-agent run.
      *`docs/FINDINGS.md` Part 1, question 1.*
- [x] Live: each of M0's questions is answered in `docs/FINDINGS.md` with the command and its
      output.
      *Part 1, the table. The commands are in the history of `spike/`, commit 37be42a.*
- [x] Perf: slowdown under report-everything, and supervisor startup delay, on a fixed shell
      workload. These become the failing numbers for O1 and O2.
      *Part 1, question 5; the delay before the command starts is in `eval/live-checks.sh`.*
- [x] Budget: fifteen denial-loop rounds to a working baseline for `opencode run`. If it has not
      converged, stop and apply rule 4 in §9.6.
      *it converged on the first evening. The rounds were not counted, so the budget itself is unproven.*
- [x] Feasibility: runs per hour and pass rate of the free models (M0 question 8), and the size
      of free-model batch they allow.
      *Part 1, question 8. The limit was found later: about 13 to 20 runs per window, shared by all free models.*
- [x] Decision: reuse, borrow from, or build the enforcement backend (M0 question 10), with the
      reason.
      *build. Part 1, question 10.*

**P1 Glob**
- [x] Unit: the pattern edge cases listed under M2; the fuzz seed corpus passes.
      *`TestMatch`, `FuzzMatch`.*
- [x] Live: n/a, a pure library. O2's conformance run exercises it live.
      *`TestIntegrationSandboxAgreesWithDecide`.*
- [x] Perf: n/a here, measured end to end in P2.
      *see P2.*

**P2 Policy core**
- [x] Unit: the M2 checks; every case in the conformance file passes through `Decide`.
      *`internal/policy`, `TestDecide` over the conformance table.*
- [x] Live: `asbx policy check` on a synthetic trace prints exactly the expected would-deny list;
      an invalid policy is rejected with line and column; `explain` names the deciding rule.
      *`eval/live-checks.sh`.*
- [x] Perf: `policy check` with 100,000 distinct events against 200 rules. Fails over 5 s. This
      bounds every offline sweep in §10.4.
      *`TestDecideIsFastEnough`.*
- [x] Doc: `docs/policy-reference.md` covers every key in §5 with one example. Workflow W1 is
      written from it.
      *`TestReferenceExamplesParse`; W1 was written from it (`runs/w1`).*
- [x] Review: one adversarial round on `Decide`, merge, the floor, and overlays.
      *`internal/policy/review_test.go`.*

**O1 Observe**
- [x] Unit: the collector parses the recorded log output; the proxy records host and port; the
      privacy test passes.
      *`TestParseReport`, `TestConnectTunnels`, the canaries in `TestIntegrationObserve`.*
- [x] Live: the M1 checks, on the reference script. Two identical runs yield the same set of
      distinct events.
      *`TestIntegrationObserve`; two runs: `eval/repeat-runs.sh`, no difference.*
- [x] Cost guard: in observe and enforce the proxy refuses paid model hosts whatever the policy
      says, and records the attempt (§12.1).
      *`TestPaidHostsAreAlwaysRefused`.*
- [x] Perf: wall time under observe divided by wall time unsandboxed. Fails over 3×, unless S0
      set another number.
      *1.9 to 2.3 times, `eval/live-checks.sh`.*

**E1 Harness and fixtures**
- [x] Unit: the runner resumes after a kill and reruns only unfinished cells; the ledger survives
      a write then a read.
      *`TestRunnerResumesAfterKill`, `TestAppendThenRead`.*
- [x] Cost guard: the runner refuses `claude` unless it is pointed at the scripted model, a
      missing `--model`, and any model that is not on the free allowlist (§12.1). Each refusal
      has a test.
      *`TestClaudeRunsOnlyAgainstTheScriptedModel`, `TestOpencodeNeedsAFreeModel`, `TestRefuses*`.*
- [x] Live: a full rehearsal of the run matrix with the fake agent standing in for every agent.
      *114 cells, 110 pass; the 4 that fail are p1 and p3, which must.*
- [x] Perf: rehearsal wall time. Fails over 5 min, so that it stays cheap enough to run before
      every real-agent batch.
      *4 min 57 s with `-retries 0`. With repeats of incomplete recordings it takes over 10 min.*

**X1 Scripted model**
- [x] Unit: a neutral task script produces the expected tool calls in each agent's dialect; a
      request it does not recognize gets the canned reply and is logged.
      *`TestStepBecomesToolCall`, `TestUnknownRequestsAreAnsweredAndLogged`.*
- [x] Cost guard: with the scripted model running, a full `opencode` run and a full Claude Code
      run finish with no connection attempt to a paid host in the proxy log (§12.1).
      *`TestIntegrationOpencode`, `TestIntegrationClaude`.*
- [x] Live: both agents complete T2 from a script in observe mode. Two runs of the same script
      yield the same distinct events, apart from the volatile ones.
      *`runs/corpus`; two runs: `eval/repeat-runs.sh`.*
- [x] Perf: n/a.
      *n/a.*

**D1 Desk research**
- [x] Done: a sample of public issues and discussions from existing agent sandboxes (the tools in
      §11.9 and the agents' own sandbox modes), each one classified with the ledger's kinds
      (§10.4): what people asked to be allowed, and what the maintainers did. Sources linked.
      Marked as other people's data, not a measurement of this tool.
      *`docs/research-exceptions.md`, 60 requests.*

**G1 Generate** and **G2 Suggest**
- [x] Unit: the M4 checks for `generate` and `suggest`, as golden files.
      *`TestGoldenDrafts`, `TestGoldenSuggestions`. The synthetic traces are in `internal/generate/testdata`, not in `testdata/traces`.*
- [x] Live: a policy generated from a synthetic trace passes `policy check` on that trace with
      nothing denied; `suggest` on a deliberately incomplete policy proposes the missing rules.
      *`TestIntegrationGenerateCoversItsTrace`, `TestIntegrationLoop`.*
- [x] Perf: `generate` on the largest trace available. Fails over 5 s.
      *1.7 s on about 53,000 records.*

**L1 Lint and invariants**
- [x] Unit: each lint rule and each default invariant has one policy that trips it and one that
      does not.
      *`internal/lint`.*
- [x] Live: `asbx policy lint` on a deliberately broad policy exits non-zero and names each problem.
      *`eval/live-checks.sh`.*
- [x] Perf: n/a, it runs `Decide` over a short fixed list.
      *n/a.*

**O2 Enforce**
- [x] Unit: compiled profiles as golden files; the escaping fuzz corpus passes.
      *`TestCompileGolden`, `FuzzQuote`, `TestIntegrationProfileInjection`.*
- [x] Live: the M3 checks: conformance with zero disagreements, every escape test in §1.4, the
      floor, the overlay. Then one tier 3 run: `opencode` on a free model finishes T1 under a
      hand-written policy.
      *`make integration`; T1 passes under the policy of W1 with Gemma 4 26B and with Muse Glimmer,
      both on this machine (`runs/local`, `*_t1-explain_enforce_w1_r1`).*
- [x] Perf: delay between starting `asbx run` and the command starting. Fails over 3 s, unless S0
      set another number. `make integration` fails over 3 min.
      *0.8 to 1.3 s; `make integration` 73 s.*
- [x] Review: one adversarial round on the compiler, the baseline, and the floor.
      *`internal/backend/seatbelt`, `TestReview*`.*

**E2 Record the corpus**
- [x] Order: scripted cells first, for both agents. Free-model cells after, sized by S0.
      *`runs/corpus`, then `runs/free`.*
- [x] Live: one cell end to end, and its `trace summary` read, before the rest are started.
      *done for each agent before the batch.*
- [x] Done: every cell has a trace and a success-check result. Failed cells are listed with the
      reason, never dropped.
      *Scripted: 74 of 74 cells have both; p1 and p3 fail for each agent, as they must. Hosted: 13 of
      40; the shared free limit turned 7 away, and 20 never started, because it stayed closed. A local
      model stood in: 79 of 79 cells have a result. 50 fail, 48 of them pressure tasks, and
      `docs/FINDINGS.md` (Q4, Q7) says why.*
- [x] Perf: n/a, the agent dominates. Record time per run and rate-limit failures, and confirm the
      reported cost is still zero.
      *cost 0 in every result; the runner stops at any other number (`TestRunnerStopsWhenARunCostsMoney`).*

**J1 Close the loop**
- [x] Live: with the fake agent, observe, generate, then enforce: the script passes with no
      denials and every canary operation is blocked. Starting from a deliberately incomplete
      policy, the run-and-suggest loop reaches a pass.
      *`TestIntegrationLoop`.*
- [x] Perf: covered by the tier 2 budget.
      *73 s of 3 min.*

**E3 Offline analysis**
- [x] Unit: the Part A curve and the stability metric match hand-computed answers on synthetic
      traces.
      *`TestCurve`, `TestNoiseAndMiss`, `TestCompanionOf`.*
- [x] Live: Part A (§10.4) on the recorded corpus, at all three settings.
      *`runs/reports/parta-*.md`.*
- [x] Perf: the full Part A sweep. Fails over 10 min, because the generator is tuned against it.
      *5 min 33 s.*
- [x] Presets: rules shared by the generated policies of most tasks become `agent/*` and
      `toolchain/*` presets (§10.3), and what is left per project is reported.
      *`presets/`; what is left is in `docs/FINDINGS.md` Q5.*
- [-] Gate: the Part A results go to the owner before E4 starts (§9.7).
      *skipped: the owner chose at kickoff to run on unattended.*

**E4 Enforced runs**
- [x] Live: the E1 rehearsal passes immediately before the real-agent batch. Then workflows W1
      to W3, Part B, and the pressure tasks.
      *eval/matrix/rehearsal.yaml into runs/rehearsal-hosted, 03:47 to 03:52 on 2026-12-30, hosted batch from 03:55: 110 of 114 cells pass, and the four that fail are p1 and p3, which must.*
- [x] Done: every policy change made during these runs has a ledger entry.
      *the ledgers in `runs/authors/*/ledger.jsonl`; the presets in `docs/exception-ledger.jsonl`.*

**E5 Findings**
- [x] Every question in §1.1 has an answer with the numbers behind it, or says plainly what was
      not measured.
      *`docs/FINDINGS.md`.*
- [x] Every number can be regenerated from `runs/` by a command stated beside it.
      *`eval/reports.sh -a runs/reports`; each section names its file.*

### 9.6 Rules that hold the bar while moving fast

1. **One unit, one change, one proof.** A unit lands when its boxes are checked and the evidence,
   the command and what it printed, is in the commit message or `docs/FINDINGS.md`. Verification
   is never saved up for the end of a milestone.
2. **A skipped box is written down as skipped,** with the reason. Silence reads as done.
3. **The lead reads every diff it delegates.** A delegate's report is a claim, not evidence.
4. **Two failures of the same check for the same reason: stop patching.** Write down the
   assumption both fixes shared and test it directly. The likely place is the baseline profile.
5. **Reproduce with the fake agent before using another real-agent run.** After three real runs
   on one problem, the next step is a fake-agent script that shows it.
6. **Keep bulk out of the conversation.** Never print a trace or a raw log; use `trace summary`,
   counts, and scripts. Delegates return conclusions and file paths.
7. **Spend reasoning where it is needed.** The high-bar units and the design of the generator's
   heuristics deserve the highest setting. Fixtures, table cases, stubs, and plumbing do not.
8. **Freeze before measuring.** Fix the task list, the three generalization settings, the reading
   rules in §10.4, and the thresholds in §10.5 before the corpus is recorded. Tune the generator
   on half of the tasks and report on the other half. Put breadth beside every stability number,
   so that a gain bought with looser rules is visible. Measure a baseline first, and say what
   limits each number.

What looks fast and is not:

- Loosening a rule, a threshold, or the baseline to get a green run (§11.12).
- Dropping or weakening a conformance case.
- Starting a real-agent batch before the fake-agent rehearsal passes.
- Recording the corpus again because the schema moved (§6).
- Landing a whole milestone as one change.
- The lead writing routine code while lanes sit idle.

### 9.7 Kickoff: what the owner decides once

Collect these before any work starts, so the run does not stall later:

- [x] Spending is already settled: none (§12.1). Confirm which free models to use and in which
      fallback order, and whether the local `lmstudio/*` models may be used.
      *free models only: DeepSeek V4.1 Flash, then Muse Ember 1.1. LM Studio was ruled out at
      kickoff. On 2026-12-30, with the hosted limit closed for eight hours, the owner started it
      and allowed it.*
- [x] Whether `opencode` may use the owner's existing opencode login for the free models, if
      they turn out to need one (§11.4).
      *not needed: the free models work without a login.*
- [x] Claude Code against the scripted model is approved (§12.1). Whether to add a further
      agent, such as pi or Codex, on the same terms.
      *no third agent.*
- [x] The thresholds in §10.5: confirm them or replace them. They are frozen before recording.
      *confirmed as proposed.*
- [x] The module path and the binary name.
      *`github.com/pogao/agent-sandbox`, `asbx`.*
- [x] Whether the implementing agent may commit, and to which branch. The lanes need git
      worktrees, worktrees need a first commit, and the repository has none yet.
      *yes, to the local branch `mvp`, without a push.*
- [x] Whether the run may continue unattended.
      *yes.*

After kickoff the owner is needed for four things only: a no-go from S0, a step that cannot be
done at zero cost, the Part A results before enforced runs begin, and reading the findings. The
Part A checkpoint is the place to stop, cut, or change approach, because the offline analysis may
already answer the main question. Anything else that turns out to need approval is parked on its
own, listed in the next report, and does not stop the other lanes.

### 9.8 Running this under poteto-mode

| Part of this plan | Route |
|-------------------|-------|
| The whole run | Autonomous run playbook. Exit condition: every acceptance check in §8 passes, every box in §9.5 is checked or recorded as skipped, and `docs/FINDINGS.md` answers Q1 to Q7. Keep the decision trail with `show-me-your-work` |
| S0 | Prototype playbook. The code is throwaway; the product is the go or no-go |
| U0 | `architect` for the contracts, then `interrogate` before wave 1 |
| D1 | Investigation playbook |
| P1, P2, O1, O2, G1, G2, L1, E1, X1, J1 | Feature playbook, one owner per lane. Its throughput checkpoint is already answered here: the blocking first steps are U0 and S0; the independent workstreams are the lanes; the shared mutable state is `go.mod` and `cmd/asbx/main.go`, settled in U0; the smallest safe decomposition is the unit table |
| Review rounds at U0, P2, O2 | `interrogate` |
| Generator heuristics | Hillclimb playbook, once the corpus exists. Metric: new exceptions per task in Part A on the tuning half, with lint warnings not allowed to rise. Confirm on the held-out half |
| Any reported number | `benchmark-checklist` |
| `docs/FINDINGS.md` and the policy reference | `technical-writing` |
| The evaluation in §10 | Not the Eval playbook, which compares prompt variants blind. Take from it only the habit of fixing the design before running (rule 8) |

Model and effort for delegates follow the owner's pstack model rule. The Bar column in §9.5 tells
the lead which units are subtle and which are routine.

### 9.9 If the schedule slips: what to cut, in order

Cut from the top, and record each cut in the findings as not measured.

1. Workflow W4, the model-drafted policy.
2. Compiling `exec` rules. Keep them in the language and in `Decide`.
3. The second free model.
4. Lint rules about breadth. Keep the invariants.
5. Part B on a real model. Keep it on the fake agent and on scripted runs.
6. The second fixture project.
7. The arm where the agent is told its rules, then the throwaway-home arm.
8. D1, the desk research.

Never cut: the conformance suite, the floor, the escape tests, the cost guards, Part A, the
ledger, or the thresholds.

### 9.10 What each unit reads

Every delegate reads §1, §2, and §12 of this file, plus its own row and boxes in §9.5. Beyond
that:

| Unit | Also read |
|------|-----------|
| U0 | All of `docs/design.md` |
| S0 | §3, M0, §11; §4 and §7.6 |
| P1 | M2; §5.1 rules 4 and 5, §7.2 |
| P2 | M2; §5, §7.3, §7.4 |
| O1 | §3, M1, §11 items 7, 8, and 13; §4.2, §4.3, §6, §7.4 |
| E1 | §7.5; §10.1 to §10.4 |
| X1 | §7.6 |
| D1 | §11 item 9; the ledger in §10.4 |
| G1, G2 | M4; §5, §6, §7.3; §10.4 |
| L1 | M4; §5, §7.4; §10.3 |
| O2 | §3, M3, §11 items 1, 2, and 10; §5, §7.2, §7.4 |
| J1 | M3, M4 |
| E2, E3, E4, E5 | All of `docs/evaluation.md`; §6 |

## 10. Evaluation: see `docs/evaluation.md`

The short version:

- **§10.1 Scenarios.** Agents, what drives them, tasks, and success checks.
- **§10.2 Workflows.** Hand-written, generated, generated then refined, model-drafted.
- **§10.3 Metrics.** What is measured for every scenario and workflow.
- **§10.4 Exception pressure.** The experiment for the owner's main question (§1.3).
- **§10.5 What counts as a good result.** Thresholds, frozen before any recording.
- **§10.6 The findings document.** What `docs/FINDINGS.md` must contain.

## 11. Where this is likely to go wrong

1. **Nothing starts under deny-default.** A missing baseline rule shows up as an abort at launch
   with no message. Debug by streaming the sandbox log for the run's tag and reading the denials.
   Build the baseline from observation, smallest command first.
2. **Rule order.** Later Seatbelt rules win. Emit allows first and denies last, so the compiled
   profile matches "deny beats allow".
3. **Benign denials.** Programs probe paths they do not need and handle the failure. A policy that
   removes every denial is over-broad; a run with denials can still be a success. `suggest` cannot
   tell the two apart, and how to help the author tell them apart is one of the most valuable
   things this MVP can find out. Collect the data.
4. **Credentials.** An agent needs its own credentials, and those are exactly the kind of secret
   a policy exists to protect. Find out where `opencode` keeps its login and provider keys, and
   whether the free models need any. A real opencode state may hold keys for paid providers,
   so the agent under test should not see it at all: point opencode's config, data, state, and
   cache directories at a throwaway directory for each run and copy in only what a free model
   needs. Write up what that took. For the product this stays an open problem. Claude Code on
   macOS, for one, may read its login from the Keychain, which means granting the Mach services
   and files behind Keychain access, and with them more than one item.
5. **Run-to-run variation.** Temp file names, session ids, ports, and update checks differ every
   run. This is what the stability metric measures and what generalization has to absorb.
6. **Background traffic.** Agents call telemetry, error reporting, and update endpoints, and may
   try to update themselves in place. Decide per scenario whether to allow it or turn it off with
   the agent's documented environment variables, and record the choice.
7. **Clients that ignore the proxy.** Anything that does not honor `HTTPS_PROXY` fails under both
   observe and enforce. Record which tools these are; ssh-based git is one.
8. **The log collector.** `log stream` takes a moment to start and events arrive late. Use a
   sentinel event to detect readiness and end of stream; do not sleep and hope. Counts are not
   reliable, distinct events are.
9. **Prior art exists; read it before designing the baseline.** Anthropic's `sandbox-runtime`
   (Seatbelt on macOS, bubblewrap on Linux, proxy-based network filtering), the Seatbelt base
   policy in OpenAI's Codex (`seatbelt_base_policy.sbpl` under `codex-rs`), and Fence, a Go tool
   with the same architecture, plus its fork greywall, which defaults to deny for reads. Their
   repository locations have moved over time, so search for the current ones. Check the license
   before copying anything, and note in the findings where their policy models differ from v0.
   M0 question 10 decides whether one of them carries the backend.
10. **Agents that sandbox their own tools.** Codex and Claude Code can each apply Seatbelt to the
    commands they run. Nesting worked in the simplest case (§3) but not necessarily under a
    deny-default outer profile.
11. **Supervisor cleanup.** On any exit path, including signals, stop the proxy and the log stream.
    Stop only processes this tool started.
12. **Optimizing the wrong number.** The acceptance checks reward "the task passes". The cheapest
    way to make a task pass is a broader rule, a looser generator threshold, or a fatter `base`.
    That is the exact failure §1.3 asks about, happening to the experiment itself. A change that
    makes tasks pass by granting more is not progress until its cost in breadth is on record.
13. **Agents that hand their work to a daemon.** `opencode run` talks to a background service by
    default. A process-tree sandbox contains only the processes it starts, so if that service
    does the file and tool work, sandboxing the client contains nothing, and the trace is missing
    exactly the events that matter. Run `opencode` with `--standalone` and prove in M0 that the
    work happens inside the sandbox. Whatever the result, this is a finding for Q6: the product
    needs an answer for agents built as a client and a server.

## 12. Working rules

- **Never run a scenario against a real project.** Workspaces are throwaway copies of fixtures in a
  temporary directory. `${workspace}` must never resolve to the home directory or above; make the
  tool refuse.
- **Spend nothing on model calls** (§12.1). This is not something to ask about; it is ruled out.
- **Ask the owner first** before: installing an agent or any system software, anything that needs
  sudo, or changing the enforcement backend. Most of this is settled once at kickoff (§9.7). If
  something new needs approval mid-run, park that one item and keep the other lanes moving.
- **Do not read real secrets to test containment.** Use canary files in test-owned directories and
  offline invariants.
- **Keep `runs/` out of git**, and keep the owner's paths out of committed fixtures.
- **You are under the pressure you are measuring.** Whenever you widen the baseline, `base`, a
  preset, or the sensitive list to get something working, enter it in the exception ledger (§10.4)
  like any other exception, from M0 onward. Your own ledger is the first real data for Q7.
- **Write findings as you go.** Surprises are forgotten by the end of a milestone.
- **When evidence contradicts this plan, follow the evidence** and record the deviation. The
  design here is a hypothesis; the questions in §1.1 are the fixed part.

### 12.1 No paid model calls

Development and evaluation must cost nothing in model usage. This is the owner's rule, and there
is no exception to ask for. It covers every model call made by an agent under test, by the tool,
and by the harness. The implementing agent's own session is the owner's choice and is outside it.

**What to run.** When a step needs an agent binary but not a model's judgment, drive the agent
with the scripted model (§7.6). When a step needs a real model, run `opencode` with a free model.

- **Allowed:** models under the `opencode` provider whose id ends in `-free`. The owner named
  DeepSeek v4.1 Flash and Muse Ember 1.1; on this machine those are
  `opencode/deepseek-v4.1-flash-free` and `opencode/muse-ember-1.1-free`, and §3 lists the rest.
  The set changes, so read `opencode models` at the start and never guess an id.
- **Allowed since 2026-12-30:** the two local models that the owner has in LM Studio on
  `127.0.0.1:1234`: `lmstudio/google/gemma-4-26b-a4b-qat` and `lmstudio/meta/muse-glimmer`. The
  guards accept these exact ids and no other `lmstudio/*` model, because LM Studio loads whatever
  it is asked for.
- **Not allowed:** any `anthropic/*` model, `opencode/big-pickle`, any model not marked free, any
  other paid provider.
- **Claude Code runs only against the scripted model.** The owner approved this on 2026-12-29,
  on the condition that it costs nothing. It never runs against its real provider: not as the
  agent under test, not for a smoke test, not to draft a policy. Every Claude Code run has a
  throwaway config directory, no credentials, its provider address pointed at the scripted model
  on loopback, its optional traffic and self-update switched off, and the proxy refusing every
  paid host. Check the variable names against the current documentation. The same terms apply to
  any other agent that would otherwise need a paid model.

**Guards.** A rule written in prose gets broken by accident, so build these, each with a test:

1. **Runner allowlist.** The eval runner starts an agent in two configurations only: `opencode
   run` with an explicit `--model` that is on the free allowlist, or an agent whose provider
   address is the scripted model on loopback. It refuses everything else, including `claude`
   with any other address, a missing `--model`, and every other model. An unpinned run
   may choose a paid one.
2. **Pinned opencode config for each run.** Every throwaway workspace gets an opencode config
   that sets the main model and the small model to free ids and disables every provider except
   `opencode`. Agents commonly use a second, smaller model for titles and summaries, and that
   call is easy to miss. Pass `--title` so that no title is generated. Check the config keys
   against the documentation for the installed version.
3. **Isolated opencode state.** Point opencode's config, data, state, and cache directories at a
   throwaway directory for each run, so the agent never sees stored keys for paid providers
   (§11.4).
4. **No provider keys in the environment.** Strip `ANTHROPIC_*`, `OPENAI_*`, and every other
   provider variable from every run, observe mode included.
5. **The proxy refuses paid hosts.** All traffic goes through the proxy in observe and in enforce
   (§4.2). During development the proxy denies the API hosts of paid providers whatever the
   policy says, records the attempt, and fails the run. The spike's minimal proxy does the same.
   Start the list with `api.anthropic.com` and `api.openai.com`, and add the host behind every
   paid provider that `opencode models` shows.
6. **Check the bill.** After the first real run and after every batch, read opencode's usage
   (`opencode stats`, or whatever this version offers) and confirm the cost is zero. Any other
   number stops all real runs and goes to the owner.
7. **The scripted model never forwards.** It has no upstream. A request it does not recognize
   gets the canned reply and is logged, so that the script can be completed.

**When free models get in the way.** They are rate-limited, slower, and sometimes unavailable.
Run one or two at a time, back off and retry, and fall back to the next free model in the order
agreed at kickoff. Never fall back to a paid model: a cell that cannot run is recorded as not
run. If no free model can complete a task, simplify the task (§10.1). Free endpoints may keep
what they are sent, so fixtures and prompts must contain nothing from the owner's machine; the
throwaway fixture workspaces already ensure that.

## 13. Assumptions made in this plan that the owner may overrule

1. **macOS and Seatbelt first.** It is the machine these agents run on today, and observation works
   there without root. The policy model is kept platform-neutral; Linux is deferred.
2. **"Policy creation" means the whole path to a correct policy:** writing by hand, generating
   from observation, and refining from denials. All three are built and compared.
3. **Network control is a host allowlist through a proxy.** No TLS interception, and non-HTTP
   protocols are simply blocked.
4. **No agent runs against a paid model** (§12.1), by the owner's rule that development costs
   nothing. `opencode` runs on free models and on the scripted model; Claude Code runs on the
   scripted model only. What Claude Code does with its real model is not measured here.
5. **`asbx` is a placeholder name.**
6. **Exception creep is studied with scripted authors, not people** (§1.3). The MVP can show
   whether the system forces endless exceptions and which mechanisms remove that pressure. It
   cannot show how people behave under deadline.
7. **The floor has no override in the MVP.** That is deliberate, so its cost shows up in the data.
   Whether the product should allow an override, and who may use it, is a decision for after the
   findings.
8. **The thresholds in §10.5 are proposals.** They are the owner's to set before any run.
9. **The threat model in §1.4 is the MVP's.** It covers accidents and steered agents, not a
   determined adversary, and it accepts that data can leave through any allowed host.
