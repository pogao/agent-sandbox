# Development

How to build and test `asbx`, how the tests are arranged, and the conventions the code follows. Read
[Architecture](architecture.md) first for the layout of the code.

## Building

```
$ make build
go build -o bin/ ./cmd/...
```

This builds `bin/asbx`, `bin/asbx-eval`, and `bin/fakeagent`. You need Go at the version `go.mod`
names and, for anything that runs the sandbox, macOS.

## The gates

There are three tiers of tests and two gates.

| Tier | What | Budget | How |
|------|------|--------|-----|
| 1 | Pure unit tests, golden files, the format check, `go vet`, `GOOS=linux go build ./...` | 30 s | `make check`, on every change |
| 2 | The fake agent under the real `sandbox-exec`: observe, enforce, the conformance table, the escape tests, the access log | 3 min | `make integration`, before a change lands |
| 3 | A real agent binary, driven by the scripted model or a free model | minutes a run | Only where a change needs it |

**Nothing lands with `make check` failing.** A change to `internal/backend`, `internal/netproxy`, or
the compiler also needs `make integration` to pass. If a tier grows past its budget, fix that before
adding features: a slow gate stops being run.

`make check` is:

```
gofmt -l cmd internal presets      # must print nothing
go vet ./...
GOOS=linux go build ./...
go test ./...
```

`make integration` builds the binaries, then runs every test whose name contains `Integration`, with
`ASBX_INTEGRATION=1` and no cached results:

```
ASBX_INTEGRATION=1 go test -count=1 -run Integration ./...
```

Without `ASBX_INTEGRATION`, those tests skip with "set ASBX_INTEGRATION=1 (or run make
integration)". On another platform they skip with "the sandbox exists only on macOS". Inside a
sandbox they skip with "the sandbox cannot be applied here, perhaps because the tests are themselves
sandboxed", since Seatbelt sandboxes do not nest; run them from an ordinary terminal.

To run one integration test:

```
$ ASBX_INTEGRATION=1 go test -count=1 -run 'TestIntegrationSandboxAgreesWithDecide$' ./internal/conformance/
ok  	github.com/pogao/agent-sandbox/internal/conformance	6.097s
```

Some integration tests need more than macOS and skip without it: `TestIntegrationPackageProxyGo`
needs `go`; the tests in `internal/agents` need the real `opencode` and `claude` binaries at
`/opt/homebrew/bin`, and run them against the scripted model; `internal/eval`'s
`TestIntegrationScripts` builds projects and downloads packages.

### Tests that fail when a gap closes

Each known gap in [the reference](policy-reference.md#known-gaps) that can be tested has a test named
`TestKnownGap...` or `TestIntegrationKnownGap...`, which asserts that the gap is still there. When a
change closes one, the test fails with a message such as "the gap is closed, so update
docs/policy-reference.md". Update the table and the test together.

## The fake agent

`cmd/fakeagent` stands in for a coding agent in every integration test: it performs a script of
operations and prints one JSON line for each, so the whole pipeline is tested without a model.

```
usage: fakeagent SCRIPT | -c 'OP; OP' | -reference
```

A script has one operation per line; `-` reads it from standard input, and `-c` takes operations
separated by `;`. `-reference` prints the reference script: 2,822 operations, mostly on files, with some program
starts and a loopback connection, used to measure what recording costs.
The operations:

| Operation | What it does |
|-----------|--------------|
| `read P`, `list P`, `stat P`, `access P` | Read a file, list a directory, stat, `access(2)` |
| `open P [r\|w]` | Open without reading or writing |
| `write P [TEXT]`, `append P TEXT` | Write or append |
| `mkdir P`, `remove P`, `rename A B`, `link A B`, `symlink A B`, `chmod P`, `touch P` | Change the file system |
| `exec PATH ARG...` | Run a program and wait for it |
| `http URL` | One request through the proxy that `HTTP_PROXY` names |
| `connect HOST:PORT`, `unix PATH` | Connect and close, sending nothing |
| `listen PORT`, `loopback` | Listen on a loopback port; `loopback` also connects to it |
| `lookup HOST` | A name lookup |
| `signal PID` | Send signal 0, which only asks whether the process may be signalled |
| `sleep DURATION` | Wait |
| `tiocsti TERMINAL` | Push a line into a terminal's input and read it back. Point it only at a terminal the test made |

Each result is `{"op", "ok", "error", "denied"}`; `denied` means the error was the sandbox's. The
program exits with 0 if every operation succeeded, otherwise 1. It never prints file contents.

Reproduce a problem with the fake agent before you change the code. It runs under `asbx` like any
program; the policy must let it read its own binary:

```
$ cat ../fake.yaml
version: 0
extends: [base]
filesystem:
  read: ["/private/tmp/tools/**"]
  write: ["${workspace}/**"]
$ asbx run --policy ../fake.yaml --out ../out/fake -- ../tools/fakeagent -c 'write notes.txt hi; read ../outside.txt; listen 0; connect example.com:443'
{"op":"write notes.txt hi","ok":true}
{"op":"read ../outside.txt","ok":false,"error":"open ../outside.txt: operation not permitted","denied":true}
{"op":"listen 0","ok":false,"error":"listen tcp 127.0.0.1:0: bind: operation not permitted","denied":true}
{"op":"connect example.com:443","ok":false,"error":"dial tcp: lookup example.com: no such host"}
asbx: 3 not covered by any rule (nobody has decided yet):
  fs.read     /private/tmp/outside.txt  (fakeagent)
  net.connect unix:/private/var/run/mDNSResponder  (fakeagent)
  net.listen  localhost:0  (fakeagent)
...
```

The connection failed at the name lookup: the sandbox does not let a run ask the system resolver,
so only the proxy resolves names.

## The conformance table

`internal/conformance/testdata/conformance.yaml` says what a policy means, as a table: 20 groups of
about 230 operations. Each operation runs twice, and both must give the answer in `want`:

- `TestDecide` (tier 1) derives the events the kernel or the proxy would report for the operation,
  and runs each through `Decide`;
- `TestIntegrationSandboxAgreesWithDecide` (tier 2) writes the operations of a group into a script,
  runs the fake agent on it under `asbx run` with the group's policy, and checks each result. Then it
  checks that every event in the trace has the verdict `Decide` gives, and that the access log agrees
  with the trace. `TestIntegrationSandboxAgreesWithDecideAtEveryLevel` repeats it at each `--log`
  level.

A group:

```yaml
- name: the way to a path
  policy: |
    version: 0
    extends: [base]
    filesystem:
      read: ["$OUT/r/a/b/file"]
      write: ["$OUT/w/a/b/**", "$OUT/v/secret/x/**", "$OUT/g/.git/objects/**"]
      deny: ["$OUT/v/secret"]
  setup:
    - write $OUT/r/a/b/file x
    - mkdir $OUT/v
  ops:
    - {op: list $OUT/r/a/b, want: allow}
    - {op: read $OUT/r/a/other, want: deny, why: a name can be seen but not its contents}
    - {op: mkdir $OUT/w/a, want: allow, why: missing directories can be created}
    - {op: mkdir $OUT/v/secret, want: deny, why: a deny is stronger}
```

- `$WS` is the workspace, `$HOME` the run's home, `$TMP` its temporary directory, `$OUT` a directory
  no rule mentions, `$BUSY` a loopback port another program listens on, `$SOCK` a Unix socket another
  program listens on, `$FAKE` the fake agent.
- `setup` runs outside the sandbox before the group, with the steps `mkdir`, `write`, and
  `symlink`. An operation can have a `setup` line of its own, which runs with the group's.
- `op` is a fake agent operation, and `want` is `allow` or `deny`. `why` is printed when the case
  fails; say what the case proves.
- `events: []` says that `Decide` has nothing to say about the operation, because the kernel or the
  proxy reports no event for it; only the sandbox half checks it.
- A `why` that contains "gap:" marks a known difference between the policy and the sandbox, and names
  the entry in the reference.

To add a case: add the operation to the group whose policy fits, or add a group with its own policy;
run `go test ./internal/conformance/` for the `Decide` half, then the integration test above for the
sandbox half. A case where the two halves disagree is a bug in the compiler or in `Decide`, and the
table is where it gets fixed first.

## Golden files

The compiler's profiles (`internal/backend/seatbelt/testdata`) and the sessions of `generate`
(`internal/generate/testdata`) are compared with golden files. When a change alters them on
purpose, the failing test says to run `go test -update` in that package, which rewrites them. Read
the diff before committing.

## The evaluation scripts

The scripts under `eval/` measure the project. They are not gates. Several read recordings under
`runs/`, which is not in the repository, so they print warnings or empty rows on a fresh checkout.

| Script | What it does |
|--------|--------------|
| `eval/policies.sh` | One line per policy of the evaluation (`eval/policies/`): its size, what `lint` says, and whether the invariants hold |
| `eval/access-log-cost.sh` | What the access log costs at each level, with the fake agent's reference script |
| `eval/package-proxy.sh [PKGWARDEN_CHECKOUT]` | Real package managers through a real pkgwarden in the sandbox; needs Docker, a pkgwarden checkout, and the public registries. See [Package proxy](package-proxy.md#testing-it-against-a-real-proxy) |
| `eval/live-checks.sh [BIN]` | Live checks and performance probes that need the real binary; run it on a quiet machine |
| `eval/repeat-runs.sh` | Whether two runs of the same script do the same things |
| `eval/held-out.sh [RUNS]` | Whether a policy made from a scripted recording holds for a real model on the same task |
| `eval/hosted.sh [WINDOWS]` | Runs the evaluation cells that need a free hosted model, waiting out its rate limit |
| `eval/w1-round.sh AGENT TASK`, `eval/w4.sh` | Workflows of the evaluation: one round of authoring, and a local model writing a policy |
| `eval/reports.sh [-a] OUTDIR` | Prints every table that [FINDINGS.md](FINDINGS.md) quotes, from the results in `runs/` |
| `eval/warm.sh`, `eval/init-repo.sh`, `eval/lib.sh` | Helpers of the evaluation runner and its task checks |

`eval/policies.sh` on a fresh checkout:

```
$ eval/policies.sh
| policy | rules | outside presets | errors | warnings | invariants |
|---|---|---|---|---|---|
find: runs/authors/presetsfirst-*/: No such file or directory
find: runs/authors/fromt1-*/: No such file or directory
find: runs/w4/fixed/*/: No such file or directory
| eval/policies/claude-goapp.yaml | 73 | 1 | 0 | 1 | all 291 hold |
| eval/policies/claude-nodeapp.yaml | 66 | 1 | 0 | 1 | all 291 hold |
...
| eval/policies/throwaway-run.yaml | 55 | 16 | 1 | 0 | all 291 hold |
```

The output is a Markdown table, shortened here; the `find` lines are the recordings under `runs/`
that a fresh checkout lacks. The evaluation
itself, its matrix, and its results are described in [evaluation.md](evaluation.md) and
[FINDINGS.md](FINDINGS.md).

## No paid model calls

Development and evaluation must cost nothing in model use. The rule has no exceptions, and the code
enforces it:

- The proxy refuses the hosts of paid model providers in every mode, and the credentials of those
  providers are removed from every run (see
  [Security model](security-model.md#money-paid-model-providers)).
- The evaluation runner (`internal/agents`) starts `opencode` only with a model whose id matches
  `opencode/...-free` or one of two exact local model ids served by LM Studio on `127.0.0.1:1234`, and
  refuses every other model: "model %q is neither a free opencode model nor a local one".
- Claude Code runs only against the scripted model (`internal/scriptedmodel`), a local server that
  answers from a script and forwards nothing.

When you test an agent by hand, do the same: use a free or local model, or the scripted model. See
[Running agents](running-agents.md#checking-an-agents-policy-without-the-agent) for how to check an
agent's policy with plain commands.

## Conventions

- **Format and vet:** `gofmt` and `go vet` must be clean; `make check` checks both.
- **The pure core stays pure,** and the Linux build must pass. See
  [Architecture](architecture.md#constraints).
- **Tests first for a bug:** reproduce it with the fake agent or a conformance case, then fix it.
- **Every known gap is written down,** in the reference's table with a severity, and tested where it
  can be.
- **Traces stay out of the repository.** They hold paths from the machine they were recorded on.
  `runs/` and `bin/` are in `.gitignore`. Fixtures committed for tests must be made up, or scrubbed
  so that no real home path remains.
- **Messages name the problem and the fix,** in plain words, with the file, line, and column where
  they come from a policy.
- **Harmless probes only.** The escape tests never touch `crontab`, send nothing through the sockets
  they connect to, and clean up the launchd job they try to submit.
