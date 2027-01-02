# asbx documentation

`asbx` runs a coding agent, or any command, inside a macOS Seatbelt sandbox under a policy you can
read: which files it may read and write, which hosts it may reach, and which programs it may start.
It records what the command tried, and helps you write and maintain the policy from those records.
It runs on macOS only.

## Start here

1. [Getting started](getting-started.md): build it, run a first command, read a refusal.
2. [Concepts](concepts.md): the words, the modes, the policy model, the kinds of events, where the
   policy is enforced, the throwaway home, and the decision function.
3. [Security model](security-model.md): what the sandbox stops, what it does not, and every known gap
   in one place. Read it before you rely on the sandbox.

## Using asbx

- [Running agents](running-agents.md): the built-in default, the presets, how the environment is
  handled, and how to check an agent's policy with plain commands.
- [Writing and maintaining policies](writing-policies.md): the workflow from a recording to a policy
  and back, with observe, generate, lint, suggest, explain, show, describe, compile, usage, and check.
- [The package proxy](package-proxy.md): dependencies only through a proxy such as pkgwarden.
- [The access log](access-log.md): what a run tried and what was decided, and what the log cannot
  tell you.
- [Troubleshooting](troubleshooting.md): refusals that are not what they seem, and what to do.

## Reference

- [CLI reference](cli.md): every command and flag.
- [Policy reference](policy-reference.md): the policy language, the presets, the sensitive and
  guarded lists, the fixed baseline, the access log format, and the tables of known gaps.

## Contributing

- [Architecture](architecture.md): the packages, how a run flows, and the constraints the code keeps.
- [Development](development.md): the gates, the fake agent, the conformance table, the evaluation
  scripts, and the conventions.

## Background

These documents come from the research project that built `asbx`. They use section numbers shared
with the project's plan.

- [design.md](design.md): the original design of the architecture, the policy language, events and
  traces, and the components.
- [evaluation.md](evaluation.md): the evaluation protocol.
- [FINDINGS.md](FINDINGS.md): what the evaluation measured.
- [research-exceptions.md](research-exceptions.md): what users of other agent sandboxes ask to be
  allowed, from public issue trackers.
- [decisions.tsv](decisions.tsv): the project's decisions, one line each.
- [exception-ledger.jsonl](exception-ledger.jsonl): every change that widened a policy, a preset, the
  baseline, or the sensitive list after its first draft.
