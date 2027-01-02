# CLI reference

Every command and flag of `asbx`, checked against the usage text and the flag definitions in
`cmd/asbx`. For what the commands are for and how they fit together, see
[Writing and maintaining policies](writing-policies.md).

## Usage

`asbx`, `asbx help`, `asbx -h`, and `asbx --help` print this and exit with 0:

```
usage:
  asbx log [--follow] [--verdict allow|deny] [--kind KIND]... [--proc NAME] [--watched] [--hosts] DIR|FILE
  asbx observe [--workspace DIR] [--allow-write PATH]... [--pass NAME]... [--out DIR] [--tmp DIR] [--agent NAME] [--agent-version V] [--driver NAME] [--label K=V]... [--plumbing-port N]... [--anonymous] -- COMMAND
  asbx policy check --policy FILE [--invariants FILE|builtin] [--json] [--workspace DIR] TRACE...
  asbx policy compile --policy FILE [--overlay FILE]... [--workspace DIR] [--log denied|actions|all]
  asbx policy describe --policy FILE
  asbx policy explain --policy FILE [--workspace DIR] KIND TARGET
  asbx policy generate [--extends PRESET]... [--package-proxy URL] [--out DIR] [--setting tight|default|loose] [--siblings N] [--subdomains N] [--state-dirs=BOOL] TRACE...
  asbx policy lint [--overlay FILE]... [--json] [--workspace DIR] FILE
  asbx policy show --policy FILE [--resolved] [--workspace DIR]
  asbx policy suggest --policy FILE [--overlay FILE]... [--pick narrow|general] [--setting tight|default|loose] [--siblings N] [--subdomains N] [--state-dirs=BOOL] TRACE...
  asbx policy usage --policy FILE TRACE...
  asbx run [--policy FILE] [--overlay FILE]... [--package-proxy URL] [--workspace DIR] [--out DIR] [--log denied|actions|all] [--report-allows] [observe's other flags] -- COMMAND
  asbx trace summary TRACE
```

## Conventions

- **Flag order.** Flags may come before or after the other arguments. For `run` and `observe`,
  everything after `--` is the command and its own arguments.
- **Repeatable flags** are marked `...`: give the flag once per value.
- **Boolean flags** are on when given. To set one to false, write `--flag=false`, as in
  `--state-dirs=false`.
- **Output.** `asbx`'s own messages go to standard error and start with `asbx:`. Drafts and suggested
  policies go to standard output, so they can be redirected.
- **Exit codes.** `run` and `observe` exit with the command's exit code. `asbx` exits with 2 when it
  cannot do what was asked: a bad flag, a missing file, a policy that does not parse, a refused
  workspace. `policy check`, `policy explain`, and `policy lint` exit with 1 when their answer is a
  denial, a violated invariant, or a lint error; otherwise with 0.
- **Errors** name the problem: `asbx: unknown command "X"` with the usage, `asbx: flag provided but
  not defined: -bogus` with the usage line of the command, and errors in a policy file with its
  line and column.

### The directories every command resolves

| Variable | What it is |
|----------|------------|
| `~` | `$HOME`. In a run with a throwaway home, that home |
| `${workspace}` | `--workspace`, or the current directory |
| `${tmp}` | In `run` and `observe`, the run's temporary directory. In the offline commands, `$TMPDIR` of your shell |
| `${state}` | `~/Library/Caches/asbx/NAME-HASH`, where NAME is the last part of the workspace path and HASH a short hash of the whole path |
| `${realhome}` | The account's home directory, whatever `$HOME` says |

Symlinks are resolved, so `/tmp` appears as `/private/tmp`.

## asbx run

```
asbx run [--policy FILE] [--overlay FILE]... [--package-proxy URL] [--workspace DIR] [--out DIR] [--log denied|actions|all] [--report-allows] [observe's other flags] -- COMMAND
```

Runs COMMAND under a policy, denying everything the policy does not allow.

| Flag | Default | Meaning |
|------|---------|---------|
| `--policy FILE` | the built-in default | The policy. Without it, `run` builds one from presets and writes it to `default-policy.yaml` in the output directory; see [Running agents](running-agents.md#the-built-in-default) |
| `--overlay FILE` | none | A policy file merged after the policy, for this run only. Repeatable |
| `--package-proxy URL` | none | Sets `packages.proxy` after every file and overlay. See [Package proxy](package-proxy.md) |
| `--log LEVEL` | `denied` | Which allowed operations the access log holds as well: `denied` (none), `actions`, or `all`. See [The access log](access-log.md#levels) |
| `--report-allows` | off | The same as `--log all`. Given together with `--log` of another level, it is an error |
| `--workspace DIR` | the current directory | The project the command works in. It must exist and be a directory you can read and enter |
| `--out DIR` | `runs/YYYYMMDD-HHMMSS` below the current directory | Where the trace, the access log, and `default-policy.yaml` go. Made if missing. The run cannot write there |
| `--tmp DIR` | a new directory `/tmp/asbx-NNN`, removed after the run | The run's temporary directory, `${tmp}` and `TMPDIR`. A directory you give must exist and be writable, is taken from the current directory if it is relative, and is kept |
| `--agent NAME`, `--agent-version V`, `--driver NAME`, `--label K=V` | none | Recorded in the trace header (`agent`, `agent_version`, `driver`, `labels`), for your own bookkeeping. They change nothing in the run. `--label` is repeatable |
| `--plumbing-port N` | none | A loopback port the run may always reach, such as a local model server that other tooling started. Traffic to it is recorded as `plumbing`. Repeatable |
| `--anonymous` | off | Hides what would tell a hosted model whose machine this is: the account name and the listings of `/Users`, `/Volumes`, `/Applications`, `/Library/Application Support`, and Homebrew's program directories. What lies below stays usable |

`--allow-write` and `--pass` belong to `observe`; with `run` they are errors: "--allow-write belongs
to observe; with run, the policy decides what may be written", and "--pass belongs to observe; with
run, env.pass in the policy decides what is passed".

Before it makes anything, `run` checks that the workspace and `--tmp` exist and can be used (see
[Troubleshooting](troubleshooting.md#the-workspace-or-the-temporary-directory-does-not-exist)).
Before the command starts, it checks the workspace (see
[Troubleshooting](troubleshooting.md#the-run-refuses-the-workspace)), protects the policy files, the
output directory, and the `asbx` program, denies the control sockets that the environment names and
the terminals of other windows, and prepares a throwaway home if the policy asks for one. After the
command ends, it prints the report of denials and the line with the access log's path, and, if the
command changed files of `filesystem.watch_write`, a line that names them (see [The access
log](access-log.md#files-that-other-programs-act-on-later)).

Errors: `missing the command to run; put it after "--"`; `exec: "NAME": executable file not found in
$PATH`; `workspace DIR does not exist`, `is not a directory`, or `cannot be read: permission
denied`; the same for `--tmp DIR`, and `--tmp DIR cannot be written: permission denied`; `--out DIR
cannot be made: mkdir ...`; `--log "X": want denied, actions, or all`; `--report-allows means --log
all, not --log actions`; `--label "X": want NAME=VALUE`; `--plumbing-port "X" is not a port`.

## asbx observe

```
asbx observe [--workspace DIR] [--allow-write PATH]... [--pass NAME]... [--out DIR] [--tmp DIR] [--agent NAME] [--agent-version V] [--driver NAME] [--label K=V]... [--plumbing-port N]... [--anonymous] -- COMMAND
```

Runs COMMAND permissively and records what it does, for `policy generate`. It is not a boundary:
its first line says so. What observe still denies is in [Concepts](concepts.md#three-modes). It
always records at the level `all`. It passes its environment except the credentials of model
providers and the variables that look like secrets or point at a service outside the sandbox, whose
names it prints once. In its access log, a connection to a host where anyone with an account can
receive data is marked with the kind of host (see `receiver` under [policy lint](#asbx-policy-lint)).
The proxy's handshake check refuses nothing in observe: a tunnel that a run would refuse goes
through, and its log line says what the check found (`handshake`, `server_name`), so that
`policy generate` can put the host forward.
Use it on a task and content you trust; for an agent that reads what others wrote, start with `asbx
run` under the built-in default and `asbx policy suggest`.

| Flag | Default | Meaning |
|------|---------|---------|
| `--allow-write PATH` | none | One more directory the recording may write. Repeatable. Relative paths are taken from the current directory |
| `--pass NAME` | none | Passes a variable that observe would withhold because its name looks like a secret's. One name each, not a pattern: `NPM_*` is refused; repeat the flag. The variables of model providers and code hosts (`ANTHROPIC_*`, `OPENAI_*`, `GITHUB_TOKEN`, `GH_TOKEN`, and the like) reach no run, and observe says so when one is named |
| `--workspace`, `--out`, `--tmp`, `--agent`, `--agent-version`, `--driver`, `--label`, `--plumbing-port`, `--anonymous` | | As for `run` |

At the end it prints how many distinct events the trace holds and how many were denied, and warns
when the trace may be incomplete because the kernel dropped reports.

## asbx log

```
asbx log [--follow] [--verdict allow|deny] [--kind KIND]... [--proc NAME] [--watched] [--hosts] DIR|FILE
```

Prints an access log, one entry to a line. The argument is a run's output directory (the file
`access.jsonl` in it is read) or the file itself. Paths in the run's home are written `~`, and,
after a run with a throwaway home, paths in the account's home `${realhome}`, so that the output
holds no account name; the file keeps the full paths. See [The access log](access-log.md).

| Flag | Meaning |
|------|---------|
| `--follow` | Print entries as they come, until the run writes its footer. Looks for more every 200 ms |
| `--verdict allow\|deny` | Only entries with that verdict. Lines without a verdict, such as `net.close`, are left out |
| `--kind KIND` | Only entries of that kind. `fs` stands for every file kind, `net` for every network kind. Repeatable |
| `--proc NAME` | Only entries of the program with exactly that name. Proxy entries have no program |
| `--watched` | Only the allowed changes to files of `filesystem.watch_write`, which other programs act on later |
| `--hosts` | One row per host instead of entries: connections allowed and denied, bytes sent and received, of the entries the filter selects. Does not go with `--follow` |

Errors: `--verdict "X": want allow or deny`; "--hosts sums up a whole log, so it does not go with
--follow".

## asbx trace summary

```
asbx trace summary TRACE
```

A compact summary of one trace: the mode, program, exit code, and duration; whether it is
incomplete; what the variables stand for, with the account's home written `~`, or `${realhome}`
after a run with another home; the variables the command was kept from; counts by kind;
every denial; the programs that ran; the directories written and read; the platform operations.

## asbx policy generate

```
asbx policy generate [--extends PRESET]... [--package-proxy URL] [--out DIR] [--setting tight|default|loose] [--siblings N] [--subdomains N] [--state-dirs=BOOL] TRACE...
```

Drafts a policy from one or more traces, with review notes. The draft uses the real home. With an
agent preset, it begins with the warning of `real-home-agent` as a comment. A host reached with an
encrypted client hello is proposed for `network.allow` as any other, and put forward in the review
notes for `network.encrypted_hello`, never written into the draft, with what such an entry opens;
`policy suggest` does the same for one that a run refused.

| Flag | Default | Meaning |
|------|---------|---------|
| `--extends PRESET` | presets picked by fit | The presets to start from. `base` is always added. Repeatable. Without it, `generate` picks the presets that fit and says which |
| `--package-proxy URL` | none | Writes `packages.proxy: URL` into the draft |
| `--out DIR` | standard output | Writes `policy.yaml` and `review.md` into DIR. Refuses to overwrite an existing `policy.yaml`. Without it, the draft goes to standard output and the review to standard error |
| `--setting S` | `default` | How far rules generalize: `tight`, `default`, or `loose`. See [the table](writing-policies.md#2-draft-a-policy-with-generate) |
| `--siblings N` | from the setting | How many entries of a directory must be used before the whole directory is granted. 0 never does that |
| `--subdomains N` | from the setting | How many names below one domain become `*.domain`. 0 never does that |
| `--state-dirs=BOOL` | from the setting | Whether a program's own directory below `~/.cache`, `~/.local/share`, and the like is granted once anything in it is written, and a package manager's store once it is used |

Errors: `--setting "X": use tight, default, or loose`; `DIR/policy.yaml exists and may have been
edited; remove it or choose another --out`.

## asbx policy suggest

```
asbx policy suggest --policy FILE [--overlay FILE]... [--pick narrow|general] [--setting tight|default|loose] [--siblings N] [--subdomains N] [--state-dirs=BOOL] TRACE...
```

Proposes additions for what the traces were denied and the policy does not decide. It prints a
policy file of suggestions on standard output, usable as an overlay, and review notes on standard
error. It never changes a file.

| Flag | Default | Meaning |
|------|---------|---------|
| `--policy FILE` | required | The policy the traces ran under, or the one to extend |
| `--overlay FILE` | none | Overlays to count as part of the policy. Repeatable |
| `--pick narrow\|general` | `narrow` | Which option of each suggestion is active; the others are written as comments |
| `--setting`, `--siblings`, `--subdomains`, `--state-dirs` | | As for `generate` |

`suggest` reads the policy file, not `--package-proxy`. Put `packages.proxy` in the file to keep it
in step with the run.

## asbx policy lint

```
asbx policy lint [--overlay FILE]... [--json] [--workspace DIR] FILE
```

Checks a policy for rules that are too wide or dangerous. Each finding has a severity (`error`,
`warning`, or `info`), the rule and where it was written, the name of the check, and what to do.
The summary line counts errors, warnings, and notes, the rules in all, and those outside presets.
It exits with 1 if there is an error.

| Flag | Meaning |
|------|---------|
| `--overlay FILE` | Lint the policy together with an overlay. Repeatable |
| `--json` | Print the result as JSON: counts and a list of findings with `severity`, `check`, `rule`, `origin`, `message` |
| `--workspace DIR` | The workspace to resolve `${workspace}` with |

The checks:

| Check | What it finds |
|-------|---------------|
| `any-host` | A bare `*`, or `*.` in front of a suffix under which anybody can get a name, such as `*.github.io`, `*.trycloudflare.com`, or `*.co.uk` |
| `wildcard-host` | Other `*.suffix` entries; the message names the hosts of `receiver` that the entry covers |
| `receiver` | A host where anyone with an account can receive what the run sends, by kind: a code host, a paste site, a request catcher, file sharing, object storage, a chat webhook, a tunnel, a package registry that takes uploads, a model hub, or a model provider. A warning; the Go module proxy and the npm registry get a note |
| `exposure` | The policy lets the run read something worth taking (the account's real home, a guarded place that a rule opens, or a secret-looking variable in `env.pass`) and reach a host where anyone can receive it: a `receiver`, a bare `*`, a wildcard of `any-host`, or an allowed host of `network.encrypted_hello`. One warning for the policy, naming both |
| `encrypted-hello` | Each entry of `network.encrypted_hello`, a warning: a client can then reach any site that the same front serves with an encrypted client hello, and `asbx` cannot see which |
| `address` | An IP address |
| `control-socket` | A socket or loopback port that acts for whoever connects: the Docker API, a browser's debugging port, key agents, and the like |
| `broad-path` | A place that many programs or projects share, such as the whole home |
| `runs-later` | A write to what later runs outside the sandbox |
| `credentials` | A rule that names a token file on the guarded list |
| `personal` | The owner's own files, mail, messages, or photos |
| `secret-env` | `env.pass` of a variable that probably holds a secret |
| `handle-env` | `env.pass` of a variable that points at a service outside, such as `SSH_AUTH_SOCK` |
| `movable-deny` | A deny that renaming a directory gets around |
| `platform` | Any use of the `platform` section: `info` in general, an error for a service that leads out of the sandbox |
| `real-home` | `${realhome}` in a policy with a throwaway home |
| `real-home-agent` | An agent preset with the account's real home: the message names the agent's login and the transcripts of its past sessions that the run can read. `home.mode` unset means the real home |
| `never-applies` | An allow that is denied entirely |
| `partly-blocked` | An allow that the sensitive or guarded list cuts into |
| `redundant` | An allow that another one covers |
| `plain-http` | A package proxy on another machine, reached over `http` |
| `code-host` | With a package proxy, a host that serves code past it, such as `github.com` |
| `client-env` | With a package proxy, an `env.set` that points a package manager elsewhere |

## asbx policy check

```
asbx policy check --policy FILE [--invariants FILE|builtin] [--json] [--workspace DIR] TRACE...
```

Replays traces through the policy and lists what would be denied, grouped as in a run's report. Or,
with `--invariants`, checks the policy against invariants. It exits with 1 on any would-deny or
violated invariant.

| Flag | Meaning |
|------|---------|
| `--invariants builtin` | Check the built-in invariants: what no policy may allow, such as reading an SSH key |
| `--invariants FILE` | Check the invariants in FILE together with the built-in ones |
| `--json` | Print the result of the invariants as JSON. Only with `--invariants` and no traces: "--json covers the invariants only; check the traces in a call of their own" |
| `--workspace DIR` | The workspace to resolve `${workspace}` with |

An invariants file:

```yaml
version: 0

# No policy may allow these. A loopback port counts as another program's.
deny:
  - fs.read ~/Documents/taxes.pdf
  - net.connect paste.example.com          # port 443
  - proc.exec /usr/bin/osascript

# Every policy must allow these.
allow:
  - fs.write ${workspace}/main.go
  - net.listen localhost:8080
```

Each line is a kind and a target, as for `explain`. A violated invariant is printed with the line it
was written on and what breaks it:

```
$ asbx policy check --policy ../draft/policy.yaml --invariants ../inv.yaml
invariants: 3 of 299 are violated
  ../inv.yaml:12:5: proc.exec /usr/bin/osascript
    allowed by exec.default allow
  ../inv.yaml:16:5: fs.write /private/tmp/demo-go/main.go
    must be allowed, but no rule covers it
  ../inv.yaml:17:5: net.listen localhost:8080
    must be allowed, but no rule covers it
```

## asbx policy usage

```
asbx policy usage --policy FILE TRACE...
```

Says which rules the traces need. A trace needs a rule if taking the rule away would change at least
one decision for it. Sections: rules not used by any trace, those that can go all together, those
needed by exactly one trace, and those needed; then how many preset rules the traces use. It never
edits. It needs traces that recorded allows (observe, or `run --log all`).

## asbx policy explain

```
asbx policy explain --policy FILE [--workspace DIR] KIND TARGET
```

Runs one event through Decide and prints the verdict, the reason, and the rule with the file, line,
and column it came from. KIND is `fs.read`, `fs.write`, `fs.meta`, `net.connect`, `net.listen`,
`proc.exec`, or `platform`. A path must be absolute or start with `~` or `${realhome}`, as `asbx
log` writes them. A host without a port gets `:443`. The answer writes paths in `$HOME` as `~`, and,
if `$HOME` is not the account's home, those in the account's home as `${realhome}`. For `platform`,
the target is the operation and its argument, such as `"mach-lookup com.apple.trustd.agent"`. Exits
with 1 on deny.

Errors: `unknown kind "X"; use fs.read, fs.write, fs.meta, net.connect, net.listen, proc.exec, or
platform`; `"./x" is not an absolute path`.

## asbx policy show

```
asbx policy show --policy FILE [--resolved] [--workspace DIR]
```

Without `--resolved`, prints the file as written. With it, prints the merged policy: what the
variables stand for, every rule with its origin and, where a variable was expanded, its value; the
policy files that protect themselves; `exec.default`; the environment; the package proxy; and the
sizes of the sensitive and guarded lists.

## asbx policy describe

```
asbx policy describe --policy FILE
```

States the policy in plain words for an agent to read: what it may change and read, what is always
blocked, the hosts it may reach, and where temporary files go. Rules of `base` and of `${state}` are
not listed one by one.

On standard error, so that it stays out of an agent's instructions, it then tells you three things:
what of value the run can read, where data can go (each host, with its kind if lint knows it as a
`receiver`), and which files that run later the run can change.

## asbx policy compile

```
asbx policy compile --policy FILE [--overlay FILE]... [--workspace DIR] [--log denied|actions|all]
```

Prints the Seatbelt profile the policy compiles to, with the overlays merged. `--log` shows the
profile of that log level. The message tag is `asbx-example`; a run uses a random one.

## asbx-eval and fakeagent

`make build` also builds `asbx-eval`, the runner of the project's evaluation (`list`, `run`,
`status`, `report`, `parta`, `authors`, `ledger`), which is not part of the product, and
`fakeagent`, described in [Development](development.md#the-fake-agent).
