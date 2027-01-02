# Getting started

This page takes you from the source to a first sandboxed run, and shows how to read what `asbx`
reports. It assumes no knowledge of the project; the terms are defined in [Concepts](concepts.md).

## What you need

- **A Mac.** `asbx` uses Seatbelt, the sandbox built into macOS. It starts commands with
  `/usr/bin/sandbox-exec`, reads the kernel's reports with `/usr/bin/log`, and runs a small heartbeat
  through `/usr/bin/perl` to notice when the kernel drops reports. On other systems the code builds,
  but the backend only answers "seatbelt exists only on macOS". The presets assume Apple silicon:
  `toolchain/homebrew` covers `/opt/homebrew`.
- **Go**, at least the version that `go.mod` names (1.27.5), to build it. There are no prebuilt
  binaries and no install target.
- **Not already inside a sandbox.** A process that runs under Seatbelt cannot apply another profile,
  so `asbx` does not work from inside another sandbox. The integration tests skip in that case.
- `git` is optional. When it is there, `asbx` asks it where the workspace's repository takes its
  hooks, so that it can protect that directory as well.

## Build it

Clone the repository from [github.com/pogao/agent-sandbox](https://github.com/pogao/agent-sandbox),
and in its directory run:

```
$ make build
go build -o bin/ ./cmd/...
```

This builds three programs into `bin/`:

| Program | What it is |
|---------|------------|
| `bin/asbx` | The tool these pages describe |
| `bin/fakeagent` | A scripted stand-in for an agent, used by the tests. See [Development](development.md#the-fake-agent) |
| `bin/asbx-eval` | The runner of the project's evaluation. Not part of the product |

Put `bin` on your `PATH`, or call `bin/asbx` by its path. The examples below write `asbx`.

Check that it runs:

```
$ asbx help
usage:
  asbx log [--follow] [--verdict allow|deny] [--kind KIND]... [--proc NAME] [--watched] [--hosts] DIR|FILE
  asbx observe [--workspace DIR] [--allow-write PATH]... [--out DIR] ...
  ...
```

The full usage text, and every flag, is in the [CLI reference](cli.md).

## A first run

Go to a project directory and put the command after `--`. The directory is the workspace: the one
place the command may write.

```
$ cd /private/tmp/demo
$ asbx run --out ../out/first -- ls -a
asbx: no --policy, so the built-in default with no preset for the agent: a throwaway home, and writes only in the workspace. /private/tmp/out/first/default-policy.yaml holds it
.
..
.env
README.txt
asbx: nothing is left to decide. If the work did not get done, record the command once with asbx observe, on content you trust.
asbx: 0 entries in the access log, 0 of them denied: /private/tmp/out/first/access.jsonl
```

What happened:

1. There was no `--policy`, so `asbx` used the built-in default and said so in the first line: an
   empty home of its own for the command, reading of the system, and writing only in the workspace.
   The default also adds the preset of the agent that the command names; `ls` is no agent, so there
   is none. [Running agents](running-agents.md#the-built-in-default) describes the default.
2. `ls` ran in the sandbox with the terminal attached. Its output is its own.
3. `asbx` printed a report of what was denied (nothing here) and where the access log is.

`asbx`'s own lines go to standard error and start with `asbx:`. `asbx` exits with the command's exit
code. When `asbx` itself cannot run, it prints `asbx: ` and the reason, and exits with 2.

Every example in these pages passes `--out` so that the results land in a known directory. Without
it, `asbx` writes them to `runs/` and a timestamp, below the current directory. The output directory
holds:

```
$ stat -f '%Sp %N' ../out/first/access.jsonl ../out/first/default-policy.yaml ../out/first/trace.jsonl
-rw------- ../out/first/access.jsonl
-rw-r--r-- ../out/first/default-policy.yaml
-rw------- ../out/first/trace.jsonl
```

| File | What it is |
|------|------------|
| `trace.jsonl` | The trace: the distinct events of the run, for the policy tools |
| `access.jsonl` | The access log: every report in time order, for people. Read it with `asbx log` |
| `default-policy.yaml` | Only without `--policy`: the policy the run chose, ready to copy and edit |

```
$ cat ../out/first/default-policy.yaml
# The built-in default that asbx run chose for ls. To change it, copy this file
# and pass it with --policy.
version: 0
extends: [default]
```

## Seeing a refusal

The same workspace holds a file `.env`, and there is a file beside the workspace. This command tries
four things the default does not allow: reading outside the workspace, reading `.env`, writing
outside the workspace, and reaching a host.

```
$ asbx run --out ../out/refusals -- sh -c 'cat ../outside.txt; cat .env; echo hi > ../new.txt; curl -sS -o /dev/null https://example.com; echo done'
asbx: no --policy, so the built-in default with no preset for the agent: a throwaway home, and writes only in the workspace. /private/tmp/out/refusals/default-policy.yaml holds it
cat: ../outside.txt: Operation not permitted
cat: .env: Operation not permitted
/bin/sh: ../new.txt: Operation not permitted
curl: (56) CONNECT tunnel failed, response 403
done
asbx: 3 not covered by any rule (nobody has decided yet):
  fs.read     /private/tmp/outside.txt  (cat)
  fs.write    /private/tmp/new.txt  (bash)
  net.connect example.com:443
asbx: 1 on the built-in sensitive list (no policy can allow it):
  fs.read     ${workspace}/.env  (cat)
asbx: 4 denied that the policy or its presets list as not needed; asbx policy check --policy /private/tmp/out/refusals/default-policy.yaml /private/tmp/out/refusals/trace.jsonl names the rules
asbx: 3 system operations outside the policy language were denied too; most programs do without them
asbx: if the work got done, nothing needed the undecided ones. Leave them denied, or list them under not_needed to record that.
asbx: if it did not, see what rules would allow them:
  asbx policy suggest --policy /private/tmp/out/refusals/default-policy.yaml /private/tmp/out/refusals/trace.jsonl
asbx: 14 entries in the access log, 14 of them denied: /private/tmp/out/refusals/access.jsonl
```

Each refusal reaches the program as an ordinary error: "Operation not permitted" for files, a 403
from the proxy for a host. The program decides what to do with it; here the shell went on.

The report sorts the denials by who decided them:

- **Not covered by any rule.** Nobody has decided yet. These are the only ones that ask for
  attention. If the work got done, the command did not need them.
- **On the built-in sensitive list.** `.env` files are never readable, whatever the policy says.
- **Not needed.** The system library asked for a few preference files in the real home, which the
  `base` preset lists under `not_needed`: programs do without them. They are counted, not listed.
- **System operations outside the policy language**, such as a shared-memory lookup. Counted only.

Other groups appear when they apply: denied by a rule, on the guarded list, hidden by `--anonymous`,
and "blocked although the policy allows it (please report this)". The last one should never appear;
see [Security model](security-model.md#reporting-a-difference-between-the-log-and-the-policy).

## Reading the access log

The access log holds every denial of that run with its time, the program, and what decided it:

```
$ asbx log ../out/refusals
asbx: log of an enforce run at level denied, started ...
asbx: workspace /private/tmp/demo, home /private/tmp/asbx-home-2029206464 (the account's: ${realhome}), temp /private/tmp/asbx-2818810220, policy 60cbacce967e9b36
05:21:26.421  DENY   fs.read      /private/tmp/outside.txt  cat[49577]  (file-read-data)  by no rule
05:21:26.426  DENY   fs.read      /private/tmp/demo/.env  cat[49578]  (file-read-data)  by sensitive list: "floor /**/.env" at "built-in sensitive list"
05:21:26.427  DENY   fs.write     /private/tmp/new.txt  bash[49576]  (file-write-create)  by no rule
05:21:26.432  DENY   platform     "ipc-posix-shm-read-data apple.shm.notification_center"  curl[49579]  (ipc-posix-shm-read-data)  by baseline
...
05:21:26.437  DENY   fs.read      ${realhome}/.CFUserTextEncoding  curl[49579]  (file-read-data)  by not needed: "filesystem.not_needed ${realhome}/.CFUserTextEncoding" at preset:base:43:7
...
05:21:26.459  DENY   net.connect  example.com:443  (proxy-connect)  conn 1  by no rule
asbx: ended ... with exit code 0; 14 entries, 14 of them denied
asbx: heartbeats: 38 sent, 0 lost; the kernel's reports came after 0.5 ms (median), 1.7 ms at most
```

`~` in the log is the run's throwaway home. A path in your own home is written `${realhome}`, as a
policy writes it, so that the output can be shared without your account's name.

By default the log holds refusals and connections through the proxy only; `--log actions` and
`--log all` add allowed operations. [The access log](access-log.md) explains the levels, the
filters, and what the log cannot tell you.

## Where to go next

- To run an agent, see [Running agents](running-agents.md). Under a policy with your real home, the
  agent's login and past transcripts are readable to the run; `asbx policy lint` says so.
- To write a policy of your own from what a command really does, see
  [Writing and maintaining policies](writing-policies.md).
- If something fails, see [Troubleshooting](troubleshooting.md).
- Before trusting the sandbox with anything, read the [Security model](security-model.md).

In these pages, the account's home directory is written `~` where `asbx` prints it in full, and the
examples ran in directories below `/private/tmp`. Output is shortened where it says `...`.
