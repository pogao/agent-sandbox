# Architecture

This page is for contributors: how the code is laid out, how a run flows through it, and the
constraints that keep it correct. The original design, with its reasons, is in
[design.md](design.md) §4 and §7; where this page and the code disagree with it, the code wins.

## One decision function

Everything is built around `policy.Decide` (`internal/policy/decide.go`): given a resolved policy
and an event, it returns allow or deny and what decided, with no I/O. It is the single definition of
what a policy means.

```
                  policy.yaml + presets + overlays
                              │ load, validate, resolve
                              ▼
                      ┌────────────────┐
  event ─────────────▶│ Decide(policy, │──▶ allow or deny, and the rule that decided
                      │        event)  │
                      └────────────────┘
                        ▲      ▲      ▲
  explain, check, usage,│      │      │ compile to a Seatbelt profile,
  lint, describe,       │      │      │ and the proxy's host check
  generate, suggest     │      │      │ (tested to agree with Decide)
                        │   conformance tests
                        │
                  trace.jsonl, access.jsonl  ◀── observe and run
```

The offline commands apply `Decide` to recorded traces, so any policy can be checked against any
trace at once. The compiler and the proxy enforce the same policy in the kernel and in the network,
and the [conformance table](development.md#the-conformance-table) proves that they agree with
`Decide`. Every run checks again: each kernel report goes through `Decide`, and a difference is
flagged (see [Concepts](concepts.md#decide-and-why-the-profile-is-tested-against-it)).

## The packages

| Package | What it does |
|---------|--------------|
| `cmd/asbx` | The command line. `main.go` dispatches; `session.go` prepares what `run` and `observe` share (directories, environment, throwaway home, proxy, the access log); `run.go` and `observe.go` start the two modes; `report.go` groups denials for the report; `guard.go` checks the workspace and finds what to protect; `packages.go` and `uv.go` set up package managers; `log.go` and `accesslog.go` read and write the access log; `policy_*.go` and `trace_summary.go` are the offline commands |
| `internal/policy` | Strict YAML loading with line and column (`document.go`, `load.go`), preset merge, variable expansion (`policy.go`), the sensitive and guarded lists (`floor.go`), hosts (`host.go`), the package proxy option (`packages.go`), `Decide` and its reasons (`decide.go`), `describe.go` and `usage.go` |
| `internal/policy/glob` | The one glob implementation: parses a pattern once and gives both the Go matcher and the Seatbelt filters |
| `internal/event` | The event and trace types, the trace file, and the pure mapping from raw kernel operations to events (`KindOf`, `derive`) |
| `internal/backend` | The platform-neutral boundary: a `Backend` has `Name`, `Available`, and `Run(ctx, Spec)` |
| `internal/backend/seatbelt` | The macOS backend. The profile compiler (`compile.go`), the fixed baseline (`baseline.go`), and the parser of the kernel's reports (`parse.go`) are pure and build everywhere; the launcher, the log collector, and the port and terminal probes are darwin only. `backend_other.go` makes every other platform say "seatbelt exists only on macOS" |
| `internal/netproxy` | The HTTP and CONNECT proxy every connection to another machine goes through. It checks the host, refuses paid model providers (`paid.go`) and local addresses, requires the TLS handshake of a tunnel to name its host (`hello.go`), records every request, and does not look further inside TLS |
| `internal/accesslog` | The access log's format, its writer (bounded, never through a link, header and footer), and its reader |
| `internal/generate` | Traces to policy text: `Generate` drafts a policy, `Suggest` proposes additions for denials. Pure: traces and policies in, text out |
| `internal/lint` | `Lint` rates what a policy gives away; `invariants.go` holds the built-in invariants and reads invariant files |
| `internal/conformance` | The conformance table and the integration tests against the real sandbox |
| `presets` | The preset policy files, embedded into the binary |
| `cmd/fakeagent` | The stand-in agent of every integration test |
| `internal/scriptedmodel` | A local stand-in for a model provider that answers from a script, for running real agent binaries at no cost |
| `internal/agents` | The only code that builds an agent's command line, with the cost guards; used by the evaluation |
| `cmd/asbx-eval`, `internal/eval`, `internal/analyze`, `internal/authors`, `internal/ledger` | The project's evaluation ([evaluation.md](evaluation.md)); not part of the product |

## How a run flows

`asbx run` and `asbx observe` are a supervisor around `/usr/bin/sandbox-exec`:

1. **Resolve the policy.** Load the file (or build the built-in default from presets), merge the
   overlays and `--package-proxy`, and resolve the variables for this run. Check the workspace.
   Find what must be protected: the policy files, the output directory, the `asbx` program, the git
   hooks directory, the control sockets the environment names, the terminals of other windows.
2. **Prepare the run.** Make the temporary directory and, if the policy asks, the throwaway home
   with its generated files. Build the environment: `env.pass`, the package manager settings,
   `env.set`, the proxy variables, `TMPDIR`; remove the credentials of model providers.
3. **Start the proxy** on a random loopback port, with the policy's host check, and the **log
   collector**: `/usr/bin/log stream --style ndjson` for the kernel's sandbox reports, plus a
   heartbeat, a small sandboxed program whose known refusals show whether reports are getting
   through. `asbx` waits until the collector is live.
4. **Compile the profile** with a random tag for this run, write it to `asbx-*.sb` in the temporary
   directory, and start the command with `sandbox-exec -f`, with the terminal inherited. Forward
   signals; wait.
5. **Drain and write.** Read the remaining reports, write the trace and the footer of the access
   log, remove the profile file, print the report, and exit with the command's exit code.

While the run goes, each kernel report and each proxy request is parsed, decided again by `Decide`,
and appended to the access log as it arrives.

## Constraints

These keep the project correct. A change that breaks one needs a reason.

- **A pure core.** `internal/policy`, `internal/event`, `internal/generate`, and `internal/lint`
  import nothing platform-specific and read only the files they are given. `GOOS=linux go build
  ./...` is part of `make check`, as the cheap proof that the rest could run elsewhere.
- **One glob implementation.** A pattern is parsed once into a small tree, and both the matcher used
  by `Decide` and the Seatbelt filters (`literal`, `subpath`, or `regex`) are derived from it. Two
  implementations would drift, and the drift would be a security bug. Generated regular expressions
  use only escaped literals, `[^/]`, `[^/]*`, `.*`, `^`, and `$`.
- **Every string in a profile is escaped.** Every value passes through one `quote` function in
  `compile.go`, so a path with `"` or `)` cannot add a rule. An integration test tries.
- **Denies come last in the profile,** because in Seatbelt the last matching rule wins. The compiled
  profile has sections in a fixed order; see [Writing policies](writing-policies.md#9-the-seatbelt-profile-compile).
- **Few dependencies:** `github.com/goccy/go-yaml`, which rejects unknown keys and reports line and
  column; `golang.org/x/text`, with which the glob package folds case and normalizes Unicode the
  way the file system compares names; and `golang.org/x/term` for the terminal. The standard library
  does the rest, the proxy included.
- **No paid model calls, anywhere.** The proxy refuses paid providers, their credentials are removed
  from every run, and the evaluation code refuses models that are not free.

## Reading further

- [Development](development.md): the gates, the tests, and how to add a case.
- [design.md](design.md): the original design of the language, the events, and the components.
- [The policy reference](policy-reference.md): the language and every built-in list.
