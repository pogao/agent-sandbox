# The access log

Every `asbx run` and `asbx observe` writes an access log: what the command tried to reach, when,
and what was decided, one line per report, in the order the reports arrived. The trace is for the
policy tools and merges repeats; the log is for people who want to know what happened.

This page explains how to read the log and what it can and cannot tell you. The exact file format,
the limits, and the measurements are in [the reference](policy-reference.md#the-access-log).

## The file

The log is `access.jsonl` in the run's output directory, beside `trace.jsonl`. `asbx` creates it
before the command starts, afresh and never through a link, with mode 0600. If it cannot be created,
the run does not start. A later run with the same output directory replaces it. The command cannot
change the file or its directory, as it cannot change the trace.

It is JSON Lines:

- the first line is a header: the mode, the level, the start time, the run's home and the account's
  home, the workspace, the temporary directory, and a hash of the policy;
- each entry has a time, a source (`kernel` or `proxy`), a kind, a target, and a verdict, and where
  they apply what decided it (`by`, `rule`, `origin`), the program and its process id, the operation,
  and a count of merged repeats; proxy entries have a connection number, bytes, a status, and a
  duration; an allowed change to a file of `filesystem.watch_write` has `"watched": true`; in
  observe mode, a connection to a host of lint's `receiver` check has `receiver`, the kind of host;
- the last line is a footer: the end time, the exit code, counts, the heartbeats sent and lost, how
  late the kernel's reports came, and why the log may be incomplete.

An entry's `kind` and `target` are the trace's, so a line can be given to `asbx policy explain` as it
is. The log never holds file contents, program arguments, environment values, request or response
headers or bodies, the user name and password of a URL, or its query (only the length is kept).

## Reading it: `asbx log`

Read the log with `asbx log`, not with `cat`. Names that came from the run are printed as they are
only when they are plain printable text; anything else is quoted with escapes, so a crafted file name
cannot move the cursor, clear the screen, or pass for a second entry.

```
$ asbx log ../out/refusals
asbx: log of an enforce run at level denied, started ...
asbx: workspace /private/tmp/demo, home /private/tmp/asbx-home-2029206464 (the account's: ${realhome}), temp /private/tmp/asbx-2818810220, policy 60cbacce967e9b36
05:21:26.421  DENY   fs.read      /private/tmp/outside.txt  cat[49577]  (file-read-data)  by no rule
05:21:26.426  DENY   fs.read      /private/tmp/demo/.env  cat[49578]  (file-read-data)  by sensitive list: "floor /**/.env" at "built-in sensitive list"
05:21:26.427  DENY   fs.write     /private/tmp/new.txt  bash[49576]  (file-write-create)  by no rule
...
05:21:26.434  DENY   platform     "ipc-posix-shm-read-data apple.shm.notification_center"  curl[49579]  (ipc-posix-shm-read-data)  4 times  by baseline
05:21:26.437  DENY   fs.read      ${realhome}/.CFUserTextEncoding  curl[49579]  (file-read-data)  by not needed: "filesystem.not_needed ${realhome}/.CFUserTextEncoding" at preset:base:43:7
...
05:21:26.459  DENY   net.connect  example.com:443  (proxy-connect)  conn 1  by no rule
asbx: ended ... with exit code 0; 14 entries, 14 of them denied
asbx: heartbeats: 38 sent, 0 lost; the kernel's reports came after 0.5 ms (median), 1.7 ms at most
```

Each entry reads, left to right:

| Part | Example | Meaning |
|------|---------|---------|
| Time | `23:24:28.302` | When the kernel or the proxy saw it, in local time |
| Verdict | `DENY`, `allow`, `-` | What happened. `-` is a line without a verdict, such as the end of a connection |
| Kind | `fs.read` | See [Concepts](concepts.md#kinds-of-events) |
| Target | `/private/tmp/outside.txt` | The path, host and port, or operation, with the homes written short (see below) |
| Program | `cat[30877]` | The program's name and process id, for kernel reports |
| Operation | `(file-read-data)` | The kernel's or the proxy's name for it |
| Count | `4 times` | The kernel merged that many repeats into one report |
| Decided by | `by no rule` | What Decide says decided it, with the rule and where it was written |

The `by` values are: `rule` (a rule of the policy or a preset, or one of `asbx`'s own protections),
`sensitive list`, `guarded list`, `not needed`, `no rule`, `not controlled`, and `baseline` (a
system operation the fixed baseline decides). Three more name refusals that are not the policy's:
`--anonymous`; `handshake check` for a tunnel whose TLS handshake named another host, named none, or
was not TLS (see [the handshake check](policy-reference.md#the-handshake-check)), where the line
ends with why and the name the handshake carried; and `local address` for a name the proxy refused
because it leads to this machine or the local network. An encrypted client hello is not one of
them, since a rule can lift it: refused, its line says `by no rule`, with the op
`proxy-encrypted-hello`, why, and the outer name; to a host of `network.encrypted_hello`, it is
allowed by the rule that allows the host, and the line still says what the check found. In observe
mode the handshake check refuses nothing: the line of a tunnel that a run would refuse is allowed,
with the op `proxy-encrypted-hello` or `proxy-handshake-seen` and what was found. In observe mode only what every mode denies, and the guarded list, are named; the
rest of its refusals say `observe`. In observe mode a connection to a host where anyone with an
account can receive data, such as a paste site or a code host, carries `receiver` with the kind of
host, and `asbx log` marks it `RECEIVER`.

`asbx log` writes the homes short, as a policy writes them, so that what it prints can be pasted
into an issue without the account's name: `~` for the home of the run, and, when the run had a
throwaway home, `${realhome}` for the account's home. Where both fit, the longer one is used, so a
run's home inside the account's is still `~`. This holds for the target, the rule and where it was
written, the header (the workspace and the temporary directory are shown with the home they lie in,
and the account's home is never written out), the footer, `--hosts`, and the lines that are not part
of a log. The file `access.jsonl` keeps the full paths.

The header and footer lines also say when something is missing: no footer (the run still goes, or
`asbx` was stopped before it could finish the log), a last line that was cut off, reports the kernel
dropped, the log reaching its size limit, and how many reports could not be read or were cut by the
kernel.

### Filters

```
$ asbx log --kind net ../out/refusals
...
23:24:28.351  DENY   net.connect  example.com:443  (proxy-connect)  conn 1  by no rule
...
```

- `--kind KIND` keeps one kind, and may be repeated; `--kind fs` and `--kind net` stand for every
  file or network kind.
- `--verdict allow` or `--verdict deny` keeps one verdict.
- `--proc NAME` keeps one program, by its exact name.
- `--watched` keeps the changes to files that other programs act on later (below).
- `--follow` prints entries as they come, until the run ends. Start it in another terminal while a run
  goes.
- `--hosts` sums up the network instead of listing entries.

### Files that other programs act on later

Some files in the workspace are acted on later by a program outside the sandbox: `make` reads a
`Makefile`, CI runs a workflow, and the next agent session reads `AGENTS.md` or `CLAUDE.md`. The
built-in default lets the run change them and lists them in `filesystem.watch_write`; see [the
reference](policy-reference.md#filesystemguard_write-filesystemwatch_write) for the list. An allowed
change to one is logged at every level, even at `denied`, marked `WATCHED`, and the run ends with a
line that names them:

```
asbx: the run changed 2 files that other programs act on later: Makefile, sub/AGENTS.md; asbx log --watched ../out/run lists them
$ asbx log --watched ../out/run
...
09:15:08.252  allow  fs.write     /private/tmp/demo/Makefile  sh[98700]  (file-write-create)  by rule: "filesystem.write ${workspace}/**" at preset:default:12:7  WATCHED: other programs act on this file later
09:15:08.253  allow  fs.write     /private/tmp/demo/sub/AGENTS.md  sh[98700]  (file-write-create)  by rule: "filesystem.write ${workspace}/**" at preset:default:12:7  WATCHED: other programs act on this file later
asbx: ended ... with exit code 0; 2 entries, 0 of them denied; 2 changes of files that other programs act on later (--watched lists them)
```

Read those files before you run `make`, push, or start the agent again. Both the line and `asbx log`
take the names from the kernel's reports, never by opening a file of the workspace, and quote a name
as the entries do. The line names up to ten files; `asbx log --watched` lists them all. When the
kernel lost reports during the run, the line says so: the count is then a floor, and the list may
lack some. Nothing is watched inside `.git` or `node_modules`, and observe marks nothing, since its
policy is empty. The agent preset of Claude Code watches its memory files and output styles in the
home, which later sessions load as instructions.

## The network in the log

Every connection through the proxy is in the log at every level. Here a policy allows `example.com`
on ports 443 and 80; Node fetches a page over `https`, curl fetches one over plain `http` with a
query, and curl tries a host the policy does not allow:

```
$ cat ../net.yaml
version: 0
extends: [base, toolchain/homebrew]
filesystem:
  write: ["${workspace}/**"]
network:
  allow: [example.com, "example.com:80"]
$ asbx run --policy ../net.yaml --out ../out/net -- sh -c 'node -e "fetch(\"https://example.com/\").then(r => console.log(r.status))"; curl -sS -o /dev/null -w "%{http_code}\n" "http://example.com/page?token=abc"; curl -sS -o /dev/null https://example.org/'
200
404
curl: (56) CONNECT tunnel failed, response 403
...
$ asbx log --kind net ../out/net
...
23:37:53.190  allow  net.connect  example.com:443  (proxy-connect)  conn 1  by rule: "network.allow example.com" at ../net.yaml:6:11
23:37:53.332  -      net.close    example.com:443  conn 1  status 200  sent 1898, received 6245  186 ms
23:37:53.421  allow  net.http     example.com:80  (proxy-connect)  conn 2  GET http://example.com:80/page  query of 9 bytes  status 404  sent 130, received 700  69 ms  by rule: "network.allow example.com:80" at ../net.yaml:6:24
23:37:53.467  DENY   net.connect  example.org:443  (proxy-connect)  conn 3  by no rule
...
$ asbx log --hosts ../out/net
...
example.com:443  allowed 1, denied 0, sent 1898 bytes, received 6245 bytes
example.com:80  allowed 1, denied 0, sent 130 bytes, received 700 bytes
example.org:443  allowed 0, denied 1, sent 0 bytes, received 0 bytes
...
```

What this shows:

- An `https` connection is a tunnel. The log has a `net.connect` line when it is decided and a
  `net.close` line with the bytes when it ends. The status 200 is the proxy's answer to the tunnel
  request, not the page's. The URL is not there: the proxy reads only the first message of TLS,
  for the name of the site, which must be the host of the tunnel.
- A plain `http` request is one `net.http` line with the method, the URL, the page's status, and the
  bytes. The query is dropped and only its length kept (`query of 9 bytes`), so `token=abc` is not in
  the log. The path is kept as sent: a token in the path is in the log.
- A refused host is one `DENY` line. The program saw a 403.
- `--hosts` sums connections and bytes per host. A host with a tunnel that has no closing line gets
  a note that those bytes are not counted.

Connections on loopback and to Unix sockets do not go through the proxy; the kernel reports them,
as `net.connect` or `net.listen` with a `localhost:PORT` or `unix:/path` target.

## Levels

`asbx run --log LEVEL` chooses which allowed operations the kernel reports as well. Every level has
every refusal and every connection through the proxy.

| Level | What it adds |
|-------|--------------|
| `denied` (the default) | Nothing: refusals and proxy connections only |
| `actions` | Allowed writes, creations, deletions, renames, program starts, and listening and connecting on this machine |
| `all` | Every allowed operation, reads and metadata too. `--report-allows` means the same |

`asbx observe` always records everything. What a level adds goes into the trace too.

The same short script at each level, under a policy that lets it write the workspace:

```
$ asbx run --policy ../shell.yaml --log actions --out ../out/lvl-actions -- sh -c "echo x > a-actions.txt; mkdir d-actions; mv a-actions.txt d-actions/; cat README.txt >/dev/null"
asbx: 16 entries in the access log, 0 of them denied: /private/tmp/out/lvl-actions/access.jsonl
```

With other file names, the same commands left 0 entries at `denied` and 81 at `all`. At `actions`:

```
$ asbx log ../out/lvl-actions
...
23:38:00.533  allow  proc.exec    /bin/sh  sandbox-exec[36120]  (process-exec*)  by rule: "exec.default allow"
...
23:38:00.543  allow  fs.write     /private/tmp/demo/a-actions.txt  bash[36120]  (file-write-create)  by rule: "filesystem.write ${workspace}/**" at ../shell.yaml:4:11
23:38:00.545  allow  proc.exec    /bin/mkdir  bash[36122]  (process-exec*)  by rule: "exec.default allow"
...
23:38:00.549  allow  fs.write     /private/tmp/demo/d-actions  mkdir[36122]  (file-write-create)  by rule: "filesystem.write ${workspace}/**" at ../shell.yaml:4:11
23:38:00.553  allow  proc.exec    /bin/mv  bash[36123]  (process-exec*)  by rule: "exec.default allow"
...
23:38:00.557  allow  fs.write     /private/tmp/demo/a-actions.txt  mv[36123]  (file-write-unlink)  by rule: "filesystem.write ${workspace}/**" at ../shell.yaml:4:11
23:38:00.558  allow  fs.write     /private/tmp/demo/d-actions/a-actions.txt  mv[36123]  (file-write-create)  by rule: "filesystem.write ${workspace}/**" at ../shell.yaml:4:11
...
23:38:00.560  allow  proc.exec    /bin/cat  bash[36124]  (process-exec*)  by rule: "exec.default allow"
...
```

The read of `README.txt` is not there: reads appear only at `all`. A rename appears as the removal of
the old name and the creation of the new one.

To choose a level, ask what you want to know. To find out why something failed, the default is
enough. To see what a run changed and what it started, use `actions`. To review a policy with
`policy usage`, use `all`, or record with observe. `asbx policy compile --log LEVEL` shows how each
level changes the profile. The reference has measurements of the cost: on the project's test script,
the differences in time between levels were smaller than the spread between runs, and an entry takes
about 340 bytes.

The default level is not empty for a busy tool. The run of `go test` in
[Writing and maintaining policies](writing-policies.md#4-run-under-it) logged 738 refusals, almost all
Go's telemetry refused again and again, which the report counted in one line.

## When the sandbox and the policy disagree

For each kernel report, the log records what Decide says about the event. In a run under a policy,
if the kernel denied a file, network, or exec operation that the policy allows, or allowed one it
denies, the entry carries `"differs": true`, `asbx log` marks it
`DIFFERS FROM THE POLICY`, and the run's last line adds ", N where the sandbox did not do what the
policy says (please report this)". The report of the run also has a group "blocked although the policy
allows it (please report this)". There should never be any; see
[Security model](security-model.md#reporting-a-difference-between-the-log-and-the-policy).

A difference in the direction "allowed although the policy denies it" can only be seen at a level
that reports allowed operations, because at `denied` the kernel does not report what it allowed.

## What the log cannot tell you

These limits come from the kernel and the proxy. The reference's table of the log's known gaps has
the full text and the reasons.

| Limit | Severity |
|-------|----------|
| For `https`, the log has the host, the time, and the bytes, not the URL: looking inside TLS would need a certificate authority in the sandbox | Limit |
| At the default level, allowed file operations and allowed loopback connections are not logged | Limit |
| The arguments of programs are not recorded: the kernel reports the program's path only | Limit |
| The kernel can drop reports in bursts. The footer says how many heartbeats were lost, which does not catch every loss; the proxy's lines are exact | Low |
| An attempt on a name that does not exist leaves no entry, even under a denied directory, so a run can look for files it may not read without leaving the names it tried | Low |
| A refused `access(2)` leaves no trace: a program that checks a file before opening it just fails | Not a hole, but it hides why a program fails |
| The kernel cuts a report at 1,011 characters, and the run's tag goes with the cut. An operation on a path longer than about 940 bytes is then in neither the trace nor the log as itself. Under the workspace, `${tmp}`, `${state}`, and observe's writable directories such a report is still logged, as a denial with the op `cut`; elsewhere it is lost | Medium |
| A process that outlives the run is not logged after the run ends | Low |
| A request the proxy cannot read is answered 400 and not logged | Low |
| `asbx log --follow` on the log of an `asbx` that was killed waits forever, since no footer comes; stop it with Ctrl-C | Low |
| The log is not signed: programs of your own outside the sandbox can change it | Not a hole |
| The log names files and hosts. It is mode 0600 and lives in the output directory | Not a hole |

So the log is a faithful record of what the kernel and the proxy reported. It is not a record of
everything the command did: it cannot show encrypted content, arguments, names that do not exist,
checks with `access(2)`, or reports the kernel dropped.

## Limits of size

The file stops at 1 GiB, and at most 64 MiB wait in memory; what comes after is counted in the
footer as dropped. If a write fails, as on a full disk, the log stops, the run goes on, and the run
says "the access log stopped after N entries, because a write failed (...); the run went on". After `kill -9` of `asbx`, the file holds whole lines and no footer, and the
profile file `asbx-*.sb` stays in `asbx`'s temporary directory until you remove it.
