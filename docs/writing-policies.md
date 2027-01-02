# Writing and maintaining policies

The built-in default suits a quick run. A project that runs an agent every day is better served by a
policy file of its own: it says exactly what the agent may do there, it can be reviewed like code,
and the reports of later runs tell you when it needs to change.

This page follows that life cycle with one small Go project, from the first recording to pruning
rules nobody needs. Every command and output below is real, shortened where it says `...`. The keys
of the policy language are described in the [policy reference](policy-reference.md); the commands and
flags in the [CLI reference](cli.md).

## The loop in one picture

```
 observe ──▶ generate ──▶ read the draft, lint ──▶ run ──▶ the work got done? ── yes ─▶ nothing to do
                                                    ▲              │
                                                    │              no
                                                    │              ▼
                                       edit or overlay ◀── suggest / explain
```

Later, `usage` names rules that no recorded run needed, and `check` replays old traces against a
changed policy.

The project for this page is a Go module with one function and one test, in `/private/tmp/demo-go`.

## 1. Record the command with `observe`

`asbx observe` runs the command in a permissive sandbox that records what it does. It is not a
boundary: the command may reach every public host and read most of your disk. So choose a task that
is harmless, on code you wrote, but does what the agent will do every day: edit, build, test. For an
agent that will read issues, web pages, or repositories that others wrote, skip this step: start
under the built-in default with `asbx run`, and let `asbx policy suggest` turn what it was refused
into rules. A task that only reads
code gives a draft that cannot build.

Observe still refuses writes outside the workspace and the run's temporary directory. Go keeps its
build cache in the home, so a plain recording of `go test` fails:

```
$ cd /private/tmp/demo-go
$ asbx observe --out ../out/obs -- go test ./...
# example.com/demo
open ~/Library/Caches/go-build/ca/caf0e57b...-d: operation not permitted
FAIL	example.com/demo [setup failed]
FAIL
asbx: 32 distinct events, 2 of them denied, in /private/tmp/out/obs/trace.jsonl
asbx: 64 entries in the access log, 2 of them denied: /private/tmp/out/obs/access.jsonl
```

There are two ways around this. `--allow-write DIR` lets the recording write one more directory; here
that would be your real Go cache. Or point the cache at the run's temporary directory, which the
recording may write and which is removed afterwards:

```
$ asbx observe --out ../out/obs -- sh -c 'GOCACHE=$TMPDIR/go-build go test ./...'
ok  	example.com/demo	0.110s
asbx: 5944 distinct events, 5 of them denied, in /private/tmp/out/obs/trace.jsonl
asbx: the trace may be incomplete: the kernel dropped log messages: 1 of 719 heartbeats lost
asbx: 17495 entries in the access log, 273 of them denied: /private/tmp/out/obs/access.jsonl
```

The second line matters: the kernel drops reports under load, and `asbx` notices through a numbered
heartbeat. A trace with lost heartbeats may lack events, so a draft from it may lack rules. Record
again on a quiet machine if the draft fails for something the recording should have shown.

To see what a recording holds without reading it, use `trace summary`:

```
$ asbx trace summary ../out/obs/trace.jsonl
observe run of /bin/sh, exit code 0, 5.158s
INCOMPLETE: the kernel dropped log messages: 1 of 719 heartbeats lost
~ = ~, ${workspace} = /private/tmp/demo-go, ${tmp} = /private/tmp/asbx-2746044994

distinct events (allowed / denied):
  fs.read        3916 / 0
  fs.write       2009 / 5
  platform          6 / 0
  proc.exec         8 / 0

denied:
  fs.write    ~/Library/Application Support/go/telemetry/local/go@go1.27.5-go1.27.5-darwin-arm64-2027-01-02.v1.count  (go)
  fs.write    ~/Library/Application Support/go/telemetry/local/compile@go1.27.5-go1.27.5-darwin-arm64-2027-01-02.v1.count  (compile)
  ...

programs run:
  /bin/sh
  /bin/bash
  /opt/homebrew/Cellar/go/1.27.5/libexec/bin/go
  /opt/homebrew/Cellar/go/1.27.5/libexec/pkg/tool/darwin_arm64/compile
  ...
  ${tmp}/go-build2198043547/b001/demo.test
...
```

It lists the counts by kind, every denial, the programs that ran, the directories written and read,
the platform operations, and which environment variables the command had or was kept from (names
only). The five denials are Go's telemetry, which observe would not let it write in the home; Go
does without.

## 2. Draft a policy with `generate`

```
$ asbx policy generate --out ../draft ../out/obs/trace.jsonl
asbx: the recording fits these presets: base, toolchain/homebrew, toolchain/go. Name others with --extends
asbx: wrote policy.yaml (2 rules) and review.md to ../draft
$ cat ../draft/policy.yaml
# Draft from 1 trace of sh, written by asbx policy generate.
# The comment on each entry is its evidence. Read the review notes too: they list what was left out.
version: 0
extends: [base, toolchain/homebrew, toolchain/go]  # picked by asbx; the review notes say why, and what each one grants

filesystem:
  read:
    - ${workspace}/**  # 4 events by bash, compile, go, vet; the whole workspace
    - "~/Library/Application Support/go/env"  # 1 event by go
```

`generate` picks the presets that fit the recording and writes only what they do not cover. Each rule
carries its evidence as a comment. `base` is always included. Pass `--extends PRESET` (repeatable) to
choose the presets yourself instead.

Read `review.md` next to it. It says what the presets grant beyond what was used, and what was left
out on purpose:

```
$ cat ../draft/review.md
# Review notes

1 trace, 5938 distinct events that a policy decides: 5933 covered by base and toolchain/homebrew and toolchain/go, 5 by the draft's 2 rules, 0 left for you below.

## Presets that asbx picked
...
- toolchain/go: 6 distinct events, such as fs.read ~/Library/Application Support/go/telemetry/local/weekends, ... Grants write ${state}/go/**, write ${state}/go-build/**, network proxy.golang.org, network sum.golang.org

## System operations the policy language cannot express
...
- ipc-posix-shm-read-data apple.shm.notification_center  [1 event by go]
- system-info vfs.disk-space  [1 event by go]

## Traces to be careful with

The draft can only be as complete as the recording.

- ../out/obs/trace.jsonl: may lack events: the kernel dropped log messages: 1 of 719 heartbeats lost
```

Other sections appear when they apply: variables that look like secrets, other variables that are
not passed on, entries that reach beyond what was seen, places on the guarded or sensitive list that
the recording touched (never proposed as rules), and reads by a program that searched the disk. A
program that looked into 40 or more unrelated places is taken to be searching; its reads become one
line in the review and no rules.

How far `generate` widens what it saw is set with `--setting`:

| Setting | A whole directory once this many of its entries are used | `*.domain` once this many names below it are used | A tool's own directory below `~/.cache`, `~/.local/share` and the like, once it writes there |
|---------|-----|-----|-----|
| `tight` | 8 | never | no |
| `default` | 3 | 5 | yes |
| `loose` | 2 | 3 | yes |

All three grant the workspace and `${tmp}` as a whole. `--siblings N`, `--subdomains N`, and
`--state-dirs=BOOL` override one number of the chosen setting. A name that looks random, such as a
temporary file's suffix, becomes a wildcard.

`generate` refuses to overwrite a `policy.yaml` in its output directory, since it may have been
edited:

```
asbx: ../draft/policy.yaml exists and may have been edited; remove it or choose another --out
```

Without `--out`, it prints the policy on standard output and the review on standard error.

## 3. Check the draft with `lint`

```
$ asbx policy lint ../draft/policy.yaml
../draft/policy.yaml: 0 errors, 0 warnings, 0 notes; 53 rules, 2 of them outside presets
```

`lint` looks for rules that are too wide or dangerous. Here is what it says about a policy written to
show most of its checks:

```
$ cat ../broad.yaml
version: 0
extends: [base]
filesystem:
  write: ["~/**", "${workspace}/**"]
  read: ["~/.config/gh/**"]
  deny: ["${workspace}/*/secret"]
network:
  allow: ["*", "*.github.io", "localhost:9222"]
env:
  pass: [GITHUB_TOKEN, SSH_AUTH_SOCK]
$ asbx policy lint ../broad.yaml
error    ../broad.yaml:4:11  filesystem.write ~/**  [broad-path]
    lets the agent read and change a whole home directory. Name the directory the task needs, such as ~/go/pkg/mod/**.
error    ../broad.yaml:8:11  network.allow *  [any-host]
    lets the agent send data to any host. List the hosts the task needs; grant a one-off lookup with --overlay.
error    ../broad.yaml:8:16  network.allow *.github.io  [any-host]
    covers every site under .github.io, and anybody can get one. List the hosts the task needs.
error    ../broad.yaml:8:31  network.allow localhost:9222  [control-socket]
    reaches a browser's debugging port, which can read and drive every page the browser has open, signed in as you. It acts for whoever connects. Do this step outside the sandbox.
warning  ../broad.yaml:5:10  filesystem.read ~/.config/gh/**  [credentials]
    opens credentials (~/.config/gh/**), which the built-in guarded list keeps from wider rules. ...
warning  ../broad.yaml:6:10  filesystem.deny ${workspace}/*/secret  [movable-deny]
    does not hold: the agent may rename ${workspace}/x to /dev/fd/x and reach secret there. Name the directory instead of using a wildcard, or deny the name everywhere with /**/secret.
warning  ../broad.yaml:10:10  env.pass GITHUB_TOKEN  [secret-env]
    looks like a secret. The agent can send it to every host the policy allows. Name only variables that the task fails without.
warning  ../broad.yaml:10:24  env.pass SSH_AUTH_SOCK  [handle-env]
    SSH_AUTH_SOCK points at the ssh agent, which signs in to other machines as you. ...
warning  ../broad.yaml:8:11  network.allow *  [exposure]
    lets what the run can read leave, if something it reads tells it to: it can read ~/.config/gh/** (credentials), ~/**, in the account's real home, and 1 more, and send it to * (any host) and *.github.io (any site under .github.io, which anybody can get). ...
info     ../broad.yaml:4:11  filesystem.write ~/**  [partly-blocked]
    does not open what the built-in sensitive list holds inside it: ~/.ssh/**, ~/.aws/**, ~/.config/gcloud/** and 77 more. ...
../broad.yaml: 4 errors, 5 warnings, 1 notes; 46 rules, 9 of them outside presets
```

An agent reads text that others wrote: issues, web pages, files in a dependency. Any of it can tell
the agent to send what it can read somewhere. `lint` knows the common hosts where anyone with an
account can receive data (code hosts, paste sites, request catchers, file sharing, object storage,
chat webhooks, tunnels, package registries that take uploads, model hubs, and model providers) and
warns about each by kind (`receiver`). When the policy also lets the run read something worth
taking (the account's real home, a guarded place that a rule opens, or a secret-looking variable in
`env.pass`), it says which and where in one more warning (`exposure`). The Go module proxy and the
npm registry get a note only: data leaves through them in roundabout ways. A policy with the real
home and an agent preset gets one more warning (`real-home-agent`): it names the agent's login and
the transcripts of its past sessions, which the run can read. `generate` writes the same warning at
the top of a draft for an agent, since a draft uses the real home.

Each finding names the file, line, and column of the rule, the check in brackets, and what to do.
`lint` exits with 1 when there are errors, and 0 when there are only warnings and notes. The checks
are listed in the [CLI reference](cli.md#asbx-policy-lint). `--json` prints the same as JSON, and
`--overlay FILE` lints a policy together with a one-run grant.

`asbx policy check --policy FILE --invariants builtin` checks the policy against the built-in list
of invariants, such as "an SSH key cannot be read":

```
$ asbx policy check --policy ../draft/policy.yaml --invariants builtin
invariants: all 291 hold
```

## 4. Run under it

```
$ asbx run --policy ../draft/policy.yaml --out ../out/run1 -- go test ./...
ok  	example.com/demo	0.125s
asbx: 3 denied that the policy or its presets list as not needed; asbx policy check --policy ../draft/policy.yaml /private/tmp/out/run1/trace.jsonl names the rules
asbx: 2 system operations outside the policy language were denied too; most programs do without them
asbx: nothing is left to decide. If the work did not get done, record the command once with asbx observe, on content you trust.
asbx: 738 entries in the access log, 738 of them denied: /private/tmp/out/run1/access.jsonl
```

The work got done, and nothing is left to decide. After a run that did its work there is nothing to
do, whatever was denied. Note that `asbx` sees only the exit code: an agent that gave up may also
exit with 0, so look at what it did.

(The 738 denials are Go's telemetry, refused again and again. `toolchain/go` lists that directory
under `not_needed`, so it is counted, not listed. The access log keeps every one; see
[The access log](access-log.md).)

## 5. When a run needs more: `suggest`

A new task needs more than the recording showed. Here `gofmt -w` rewrites a file, and the draft
only reads the workspace:

```
$ asbx run --policy ../draft/policy.yaml --out ../out/run2 -- gofmt -w add.go
open add.go.1810587506279198114: operation not permitted
asbx: 1 not covered by any rule (nobody has decided yet):
  fs.write    ${workspace}/add.go.1810587506279198114  (gofmt)
asbx: 2 denied that the policy or its presets list as not needed; ...
asbx: to see what rules would allow the undecided ones:
  asbx policy suggest --policy ../draft/policy.yaml /private/tmp/out/run2/trace.jsonl
asbx: 3 entries in the access log, 3 of them denied: /private/tmp/out/run2/access.jsonl
```

The report separates what nobody has decided from what a rule denied. It names, in this order of
preference, a setting, a preset that answers the undecided denials (as in
[Running agents](running-agents.md#when-the-default-is-not-enough)), or the `suggest` command:

```
$ asbx policy suggest --policy ../draft/policy.yaml ../out/run2/trace.jsonl
# Suggested additions. No file was changed. Each number is one decision; the narrowest option comes first.
# Paste what you accept into the policy, or pass this text to asbx run --overlay to accept it for one run.
version: 0

filesystem:
  write:
    # 1. severity low, widens filesystem.read ${workspace}/** (../draft/policy.yaml:8:7), needed by 1 of 1 trace
    - ${workspace}/add.go.*  # 1 event by gofmt; part of the name looks random
    #    or wider, severity low, widens filesystem.read ${workspace}/** (../draft/policy.yaml:8:7), needed by 1 of 1 trace: ${workspace}/**
# Review notes

1 trace: 1 event not allowed by the policy. 1 suggestion would cover 1 of them; the rest are below.
```

Each suggestion is one decision, labelled with its lint severity, whether it widens an existing rule,
and how many of the given traces need it. The narrowest option is active and the wider ones are
comments; `--pick general` makes the general option the active one. `suggest` never edits a file.
Give it several traces to see which rules all of them need.

Its output is a policy file, so it can be used as an overlay directly:

```
$ asbx policy suggest --pick general --policy ../draft/policy.yaml ../out/run2/trace.jsonl > ../write.yaml 2>/dev/null
$ asbx run --policy ../draft/policy.yaml --overlay ../write.yaml --out ../out/run3 -- gofmt -w add.go
asbx: 2 denied that the policy or its presets list as not needed; ...
asbx: nothing is left to decide. If the work did not get done, record the command once with asbx observe, on content you trust.
asbx: 2 entries in the access log, 2 of them denied: /private/tmp/out/run3/access.jsonl
```

For a grant that one task needs, keep it in an overlay and pass it with `--overlay` when that task
runs. For a grant every run needs, paste it into the policy.

A program that checks a file before opening it, with `access(2)`, leaves no trace when it is refused.
When a run fails and the report cannot say why, it tells you to record the command once with
`asbx observe` and give that trace to `suggest`.

## 6. Ask why with `explain`

`explain` runs one event through Decide and names the rule that decides it, with its file and line:

```
$ asbx policy explain --policy ../draft/policy.yaml fs.read /private/tmp/demo-go/add.go
allow  fs.read /private/tmp/demo-go/add.go
  allow rule: filesystem.read ${workspace}/**
  written at ../draft/policy.yaml:8:7
$ asbx policy explain --policy ../draft/policy.yaml net.connect proxy.golang.org
allow  net.connect proxy.golang.org:443
  allow rule: network.allow proxy.golang.org
  written at preset:toolchain/go:16:7
$ asbx policy explain --policy ../draft/policy.yaml fs.read '~/.ssh/id_ed25519'
deny  fs.read ~/.ssh/id_ed25519
  built-in sensitive list: ~/.ssh/**. No policy can allow this.
$ asbx policy explain --policy ../draft/policy.yaml fs.write '~/Library/Caches/go-build/00/x'
deny  fs.write ~/Library/Caches/go-build/00/x
  filesystem.not_needed ~/Library/Caches/go-build/** says that programs do without this, and nothing allows it
  written at preset:toolchain/go:9:7
```

The kinds are `fs.read`, `fs.write`, `fs.meta`, `net.connect`, `net.listen`, `proc.exec`, and
`platform`. A path must be absolute or start with `~`; a host without a port gets `:443`. `explain`
exits with 1 when the answer is deny. A line of the access log can be given to it as it is: the log
uses the same kinds and targets.

`explain` resolves `${workspace}` to the current directory (or `--workspace`) and `${tmp}` to the
`TMPDIR` of your shell. In a run, `${tmp}` is a fresh directory instead, so an answer about a path in
your own temporary directory can differ from what a run would do.

## 7. See the whole policy with `show`

`show` prints the file. `show --resolved` prints what the policy becomes after every preset is
merged: each rule with where it came from, what the variables stand for, the environment, and the
counts of the built-in lists.

```
$ asbx policy show --policy ../draft/policy.yaml --resolved
~ = ~
${workspace} = /private/tmp/demo-go
${tmp} = /private/tmp/T
${state} = ~/Library/Caches/asbx/demo-go-1bc62e81c2a2

filesystem.read
  /                                            preset:base:6:7
...
filesystem.write
...
  ${tmp}/**                                    preset:base:37:7         = /private/tmp/T/**
  /private/tmp/diff.*                          preset:base:39:7
  ${state}/go/**                               preset:toolchain/go:5:7  = ~/Library/Caches/asbx/demo-go-1bc62e81c2a2/go/**
  ${state}/go-build/**                         preset:toolchain/go:6:7  = ~/Library/Caches/asbx/demo-go-1bc62e81c2a2/go-build/**
...
network.allow
  proxy.golang.org                             preset:toolchain/go:16:7
  sum.golang.org                               preset:toolchain/go:17:7
...
exec.default allow
env.pass PATH HOME USER LOGNAME SHELL TERM COLORTERM LANG LC_* TZ TMPDIR
env.set GOPATH=~/Library/Caches/asbx/demo-go-1bc62e81c2a2/go
env.set GOCACHE=~/Library/Caches/asbx/demo-go-1bc62e81c2a2/go-build
env.set GOBIN=~/go/bin

plus the built-in sensitive list, 98 patterns that no rule can override
and the built-in guarded list, 122 patterns that only a rule that names them opens
```

`${state}` is a directory for this workspace below `~/Library/Caches/asbx`: the workspace's name and
a short hash of its path. It stays from one run to the next. Delete it whenever you like; Go makes its
module files read-only, so run `chmod -R u+w` on it first.

## 8. What an agent is told: `describe`

`describe` writes the policy in plain words, for an agent to read, for example in its instruction
file, so that it does not waste turns on what will be refused:

```
$ asbx policy describe --policy ../draft/policy.yaml
You are running inside a sandbox. The operating system enforces these rules, so a blocked action fails with "Operation not permitted" however it is attempted. Do not retry a blocked action or look for a way around it: use an allowed path, or say what you could not do.

Files you may change: nothing
Package and build caches are private to this sandbox. Leave the variables alone that point to them, such as GOCACHE.
Files you may read as well: /opt/homebrew/**, ${workspace}/**, ~/Library/Application Support/go/env
Never accessible: /opt/homebrew/var/**
Always blocked, whatever the task: SSH keys, cloud and git credentials, browser and password-manager data, shell history, and .env files; also changing shell startup files, launch agents, git hooks, and git config (so git init, git clone, and git config fail).
Network hosts you may reach: proxy.golang.org, sum.golang.org. Everything else is blocked, including direct connections that ignore the HTTP proxy settings. A TLS connection must name the host it was opened to.
Temporary files belong in $TMPDIR, not /tmp.
```

The lists leave out the rules of `base`, such as writing `${tmp}`, and the caches in `${state}`, which
the second line stands for. So "Files you may change: nothing" means nothing beyond those.

## 9. The Seatbelt profile: `compile`

`compile` prints the profile that `asbx run` would give the kernel. It is for checking and
debugging; you never need to write one.

```
$ asbx policy compile --policy ../draft/policy.yaml
(version 1)
(deny default (with message "asbx-example"))

; baseline
(allow process-fork)
(allow file-read-metadata)
...
; filesystem.read
...
(allow file-read-data file-read-xattr file-map-executable (subpath "/private/tmp/demo-go"))
...
```

Its sections come in this order: the baseline, `filesystem.read`, `filesystem.write`, the guarded
places, the directories that lead to rules, exec, network, and last the denies, so that they win.
`--log actions` and `--log all` show how each level adds reports: an allow for writes splits into a
quiet rule and one `(with report)`. In a run, the message tag is random for each run; `compile`
writes `asbx-example`.

## 10. Keep it small: `usage`

Over time, a policy collects rules that were needed once. `usage` replays recorded traces and says,
for each rule, which traces need it. A trace needs a rule if taking the rule away would change at
least one decision for that trace:

```
$ asbx policy usage --policy ../draft/policy.yaml ../out/obs/trace.jsonl ../out/run1/trace.jsonl
Needed by exactly one trace (candidates for an overlay):
  filesystem.read ${workspace}/**                      ../draft/policy.yaml:8:7  ../out/obs/trace.jsonl
  filesystem.read ~/Library/Application Support/go/env ../draft/policy.yaml:9:7  ../out/obs/trace.jsonl
Presets: the traces use 12 of their 28 rules.
```

The sections are "Not used by any trace (candidates for removal)", "Can go, all of them together",
"Needed by exactly one trace (candidates for an overlay)", and "Needed". `usage` only reports; it
never edits.

Use traces that recorded allows: an observe recording, or a run with `--log all`. A run at the default
log level records refusals only, so from its trace alone every allow rule looks unused.

## 11. Replay old runs with `check`

After an edit, `check` tells you whether recorded runs would still get what they needed:

```
$ asbx policy check --policy ../draft/policy.yaml ../out/run2/trace.jsonl
../out/run2/trace.jsonl: 1 of 3 distinct events would be denied
  not covered by any rule:
    fs.write    /private/tmp/demo-go/add.go.1810587506279198114  (gofmt)
  denied too, but not needed:
    2      by filesystem.not_needed ~/Library/Application Support/go/telemetry/**  preset:toolchain/go:10:7
```

It exits with 1 when anything would be denied, so it fits in a script or a CI job. With
`--invariants FILE` it checks a file of your own invariants instead of the built-in ones; the format
is in the [CLI reference](cli.md#asbx-policy-check).

## Writing a policy without a recording

Begin with `extends: [base]` and the workspace:

```yaml
version: 0
description: Shell work in this directory.
extends: [base]
filesystem:
  write: ["${workspace}/**"]
```

Then run, and let the reports name the presets and rules. This takes several failed runs, because a
program stops at the first thing it misses. A recording is usually faster.

## Rules of thumb

- Prefer a preset to a list of paths: presets move package stores into `${state}` and were checked
  against recorded runs.
- Keep one-task grants in overlays, not in the policy.
- Put the policy file where the agent cannot change it. A run can never write the policy file it
  runs under, nor the files it extends, wherever they lie.
- Prefer `deny` of a named directory over a wildcard in the middle of a path: a directory that a
  wildcard stands for can be renamed away from the deny. `lint` warns about this.
- Record a denial that you decided to keep with `not_needed`, so that later reports stop asking.
- Turning on git hooks, `git init`, and `git clone` never work inside; do them outside the sandbox.
