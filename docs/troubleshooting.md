# Troubleshooting

Problems you may meet, what causes them, and what to do. Start with the report that `asbx run`
prints at the end, then the access log (`asbx log DIR`); [Reading the access log](access-log.md)
explains both.

## The run refuses the workspace

`asbx` refuses to run in a directory that is not a project, because a run may write the whole
workspace:

```
$ asbx run --workspace ~ --out ../out/ws1 -- true
asbx: no --policy, so the built-in default with no preset for the agent: a throwaway home, and writes only in the workspace. /private/tmp/out/ws1/default-policy.yaml holds it
asbx: workspace ~ contains the home directory ~; run from a project directory instead
$ asbx run --workspace /private/tmp --policy ../shell.yaml --out ../out/ws2 -- true
asbx: workspace /private/tmp is or holds /private/tmp, which holds the data of many programs or projects; run from a project directory instead
```

Other forms of the message name a place on the guarded list ("which is on the built-in guarded list
(personal files)", for `~/Documents`) or on the sensitive list ("which is on the built-in sensitive
list", for `~/.config` or `~/Library`). The fix is the same each time: `cd` into the project, or pass
`--workspace` with the project's directory. A directory that holds several projects, such as
`~/repos`, is accepted, and a run there may write all of them; avoid that.

## The workspace or the temporary directory does not exist

```
$ asbx run --workspace /private/tmp/nonexistent --policy ../shell.yaml --out ../out/ws3 -- true
asbx: workspace /private/tmp/nonexistent does not exist
```

`run` and `observe` check the workspace, and the directory given with `--tmp`, before they make or
start anything: each must exist, be a directory, and be one you can read and enter, and `--tmp` one
you can write. The message names the path and says which of these fails ("does not exist", "is not
a directory", "cannot be read: permission denied", "cannot be written: permission denied"). A
relative path is taken from the current directory. An `--out` that cannot be made is named the same
way: `--out DIR cannot be made: ...`.

The offline commands (`policy explain`, `policy compile`, `policy lint`, `policy show`, and
`policy check --invariants`) only put the path of `--workspace` in for `${workspace}`, so there the
directory need not exist.

## The command fails, and the report lists nothing

The report ends with "if the denials above do not explain why the command failed, nothing here
does. A program that checks a file before it opens it leaves no trace of the refusal." Causes:

- **`access(2)`.** A program that asks whether it may read or write a file, before it opens it, is
  refused without a report, and then fails or skips the file. Record the command with
  `asbx observe` and draft a policy from that trace, or look at what the program needs and add the
  rule.
- **A name that does not exist.** Trying a path that does not exist leaves no report, even under a
  denied directory.
- **Dropped reports.** The kernel can drop reports under load. The last lines of the access log say
  how many heartbeats were lost.
- **A system operation.** The line "N system operations outside the policy language were denied
  too" counts operations that the fixed baseline denies. `asbx log --kind platform DIR` lists them;
  most programs do without them. See the next section for one that matters.

## curl and git fail with "SSL certificate problem"

Apple's `/usr/bin/curl`, and a git that uses the system's TLS, fail over `https` in the sandbox, even
to a host the policy allows:

```
$ cat ../curl.yaml
version: 0
extends: [base]
filesystem:
  write: ["${workspace}/**"]
network:
  allow: [example.com]
$ asbx run --policy ../curl.yaml --out ../out/curl -- /usr/bin/curl -sS -o /dev/null https://example.com/
curl: (60) SSL certificate problem: unable to get local issuer certificate
...
$ asbx log --kind platform ../out/curl
...
23:44:45.836  DENY   platform     "mach-lookup com.apple.TrustEvaluationAgent"  curl[37784]  (mach-lookup)  by baseline
...
```

They ask the system service `com.apple.TrustEvaluationAgent` to check the certificate, and the
baseline denies it. Git from Homebrew failed the same way, in its helper `git-remote-http`, under a
policy with `toolchain/git`. Setting `SSL_CERT_FILE` for curl, or `GIT_SSL_CAINFO` for git, did not
help. This was seen on one machine with macOS 27.2.1.

Clients with their own certificate handling worked in the same sandbox: Node's `fetch` and Python's
`urllib`, both from Homebrew. The reference says the same of Go 1.27 or later with `SSL_CERT_FILE`
set, as `toolchain/go` does.

An overlay that grants the service made both work:

```
$ cat ../trust-ov.yaml
version: 0
platform:
  macos:
    mach_lookup: [com.apple.TrustEvaluationAgent]
$ asbx run --policy ../curl.yaml --overlay ../trust-ov.yaml --out ../out/curl2 -- /usr/bin/curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/
200
```

Whether that service has the problem the reference describes for `com.apple.trustd.agent` (that it can
be made to fetch an address named in a certificate, around the proxy) has not been examined. Until it
has, prefer a client that does not need it.

## Writing to /tmp is denied

```
$ asbx run --policy ../shell.yaml --out ../out/tmpw -- sh -c 'echo x > /tmp/asbx-doc-test; echo x > "$TMPDIR/ok"; echo $TMPDIR'
/bin/sh: /tmp/asbx-doc-test: Operation not permitted
/private/tmp/asbx-3752075873
asbx: 1 not covered by any rule (nobody has decided yet):
  fs.write    /private/tmp/asbx-doc-test  (bash)
...
```

A run gets its own temporary directory, `${tmp}`, in `TMPDIR`, and `base` lets it write there. `/tmp`
itself is shared with every program on the machine, so it is not writable. Programs that respect
`TMPDIR` work; for one that does not, set its own variable with `env.set`, or add a narrow rule.

## `asbx observe` of `go test` fails with "operation not permitted"

Observe refuses writes outside the workspace and the temporary directory, and Go keeps its build
cache in the home. Point the cache at the temporary directory
(`sh -c 'GOCACHE=$TMPDIR/go-build go test ./...'`), or add `--allow-write` with the cache directory.
[Writing and maintaining policies](writing-policies.md#1-record-the-command-with-observe) shows both.
Under a policy, `toolchain/go` points Go's caches at `${state}`.

## The built-in default does not let a tool work

The default allows the workspace, a throwaway home, and `~/.gitconfig`, plus presets for the agent
and Homebrew. A run of `go test` under it prints which presets would help. Add an overlay that
extends them; see [Running agents](running-agents.md#when-the-default-is-not-enough).

## A local server on a loopback port cannot be reached

`localhost:*` does not cover ports that were in use when the run started: they belong to other
programs. The report says so: "another program is using this port, so localhost:* does not cover it".
Name the port in an overlay, as in
[Running agents](running-agents.md#checking-an-agents-policy-without-the-agent), or pass
`--plumbing-port N` for a port that tooling around the run uses. Be careful with ports that act for
whoever connects, such as Docker's API or a browser's debugging port; `lint` flags them.

## A name resolves outside the sandbox but not inside

The sandbox denies the system resolver, so only the proxy resolves names. A program that ignores
`HTTP_PROXY` and `HTTPS_PROXY`, or that looks a name up itself, fails with "no such host". Point the
program at the proxy; most have a setting. A name that resolves to this machine or the local network
is refused by the proxy with status 403 ("... leads to this machine or the local network") even if
the policy lists it.

## REFUSED ... paid model hosts

```
asbx: REFUSED 1 attempts to reach paid model hosts: api.anthropic.com:443
```

This build never lets a run reach a paid model provider, and removes their credentials from the
environment. There is no setting to change that. See
[Security model](security-model.md#money-paid-model-providers).

## `asbx policy explain` allows what a run denied, or the reverse

Offline commands resolve `${tmp}` to `$TMPDIR` of your shell, not to the directory of a recorded run,
and `${workspace}` to `--workspace` or the current directory. If your `TMPDIR` is unset, `${tmp}`
becomes `/tmp`, which covers everything below it. Give `--workspace`, and for events under the run's
temporary directory, replay the trace with `asbx policy check`, which uses the directories the trace
recorded.

If the kernel and the policy truly disagree, the run says so; see
[Security model](security-model.md#reporting-a-difference-between-the-log-and-the-policy).

## `asbx policy generate` refuses to write

```
asbx: ../draft/policy.yaml exists and may have been edited; remove it or choose another --out
```

`generate --out` never overwrites a draft. Choose another directory, or remove the old draft after
you have kept what you changed.

## "the trace may be incomplete"

The kernel dropped reports while recording, which `asbx` notices through lost heartbeats. A draft
from that trace may lack rules. Record again on a quieter machine, or give `generate` several traces.

## An access log without a footer

The run is still going, or `asbx` was stopped before it could finish (for example with `kill -9`).
`asbx log` ends with "asbx: the log has no footer: the run still goes, or asbx was stopped before it
could finish the log, so the last entries may be missing". After a `kill -9`, remove the profile file `asbx-*.sb` that it
left in its temporary directory. `asbx log --follow` on such a log waits forever; stop it with Ctrl-C.

## Integration tests skip

See [Development](development.md#the-gates): they need `ASBX_INTEGRATION=1`, macOS, and a terminal
that is not itself sandboxed.
