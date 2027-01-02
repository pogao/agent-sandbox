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

## A program cannot check a TLS certificate

The report of the run names the program and the service it was refused:

```
$ cat ../py.yaml
version: 0
extends: [base, toolchain/apple]
filesystem:
  write: ["${workspace}/**"]
network:
  allow: [example.com]
$ asbx run --policy ../py.yaml --out ../out/py -- /usr/bin/python3 -c 'import urllib.request; urllib.request.urlopen("https://example.com/")'
...
urllib.error.URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1129)>
...
asbx: Python could not check a TLS certificate: the sandbox refused com.apple.TrustEvaluationAgent, the system's check, because it fetches the addresses named in a certificate, around the proxy. "A program cannot check a TLS certificate" in docs/troubleshooting.md says what to do
...
```

**Why.** Apple's `curl`, `git`, `python3`, and `ruby`, and Homebrew's git, which uses Apple's curl
library, check a certificate against `/etc/ssl/cert.pem`. On macOS 27.2.1 that file is OpenBSD's
list of 2021, and it lacks newer roots, such as the SSL.com root of 2022 that example.com's
certificate led to in January 2027. When their own check fails, these programs ask the system service
`com.apple.TrustEvaluationAgent`, which passes the certificate on to trustd. Go without
`SSL_CERT_FILE`, and programs that use Apple's Security framework, ask trustd
(`com.apple.trustd.agent`) directly.

**Why the sandbox refuses them.** Given a certificate, trustd fetches the addresses it names, from
outside the sandbox, past the proxy and the access log. Measured on macOS 27.2.1: a server in the
sandbox, on a loopback port the policy allowed, presented a certificate whose "CA Issuers" address
was on `http://example.com/`, with a path chosen for the test, and `/usr/bin/curl` in the same
sandbox connected to it. With `com.apple.TrustEvaluationAgent` granted, trustd requested that address
and example.com answered; the proxy saw nothing. With the service refused, nothing was requested.
Granting trustd to a Go program did the same. Anything a run can put in a path, it can send this way.
So no preset grants these services, and `asbx policy suggest` does not offer them.

**What `asbx` does instead.** Every run gets a file of the roots the system trusts,
`${tmp}/asbx-roots.pem`, exported when the run starts from
`/System/Library/Keychains/SystemRootCertificates.keychain`, and `SSL_CERT_FILE` and
`GIT_SSL_CAINFO` name it, unless the policy sets or passes them. Then Apple's curl 8.7.1, Apple's
and Homebrew's git, Go 1.27.5, and uv 0.8.15 check by themselves and never ask the service (each
measured against example.com on macOS 27.2.1; with `SSL_CERT_FILE=/etc/ssl/cert.pem`, as the Go and
uv presets used to set, Go and uv failed there). Node and Homebrew's Python have lists of their own and worked
before. If the file cannot be made, the run says so when it starts.

**What still fails, and what to do:**

- **Apple's `/usr/bin/python3` and `/usr/bin/ruby`,** whose TLS library ignores `SSL_CERT_FILE`, with a
  host whose root is missing from `/etc/ssl/cert.pem`. Use Homebrew's, or give the program the file
  (`ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])` in Python, `ca_file` in Ruby's
  `Net::HTTP`).
- **A certificate from an authority that only your keychains trust,** such as a company's own, or the
  one a network that inspects TLS presents. The file holds the system's built-in roots only. Make a
  file with the roots you need, let the run read it, and set `SSL_CERT_FILE` and `GIT_SSL_CAINFO` to it
  under `env.set`; a value the policy sets wins.
- **A program that uses Apple's Security framework,** such as one built on Swift's `URLSession`; it
  asks trustd whatever the variables say. Do that step outside the sandbox.

`SSL_CERT_FILE=/etc/ssl/cert.pem`, `--cacert /etc/ssl/cert.pem`, or `GIT_SSL_CAINFO` pointing there do
not help: that is the same old list.

**Granting the service yourself.** An overlay makes Apple's programs work as they do outside:

```
$ cat ../trust-ov.yaml
version: 0
platform:
  macos:
    mach_lookup: [com.apple.TrustEvaluationAgent]
```

Use it only for a run that you would let reach any host: the run can then send data to any address,
past the proxy, and the access log does not show it. `policy lint` warns about it.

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

`asbx` refuses paid model providers, and removes their credentials from the environment, unless
`asbx run` is given `--allow-paid-models`. No policy setting changes that. To use Claude Code or
Codex with your subscription, see
[Running agents](running-agents.md#paid-models-with-your-subscription); the project's own tests and
evaluation never do. See also [Security model](security-model.md#money-paid-model-providers).

## The agent cannot sign in with --allow-paid-models

```
asbx: env.credentials names CLAUDE_CODE_OAUTH_TOKEN, which asbx's environment does not set, so the run does not get it
```

Set the variable in the shell that starts `asbx`; `asbx` takes it from its own environment only.

```
asbx: no sign-in of Codex in ${realhome}/Library/Application Support/asbx/codex, so the run has none; ...
```

Sign in once, outside the sandbox, with the command the line gives. If Codex then still says it is
not signed in, `codex login` may have put the login in the keychain: run it again with
`-c cli_auth_credentials_store=file`.

```
asbx: the sign-in of Codex in ${realhome}/Library/Application Support/asbx/codex is kept from this run: it passes only with --allow-paid-models
```

Give the flag. If no such line appears and Codex is not signed in, no rule of the policy names the
sign-in: add `login/codex`. A wider rule, such as `${realhome}/Library/**`, does not open it.

```
asbx: the sign-in of Codex in ${realhome}/Library/Application Support/asbx/codex is kept from this run, because ... is a link, which an earlier run may have left there; ...
asbx: WARNING: after the run, ... is a link; look at it and remove it, outside the sandbox, before you sign in again: ...
```

Something that a run may write there is a link, a directory, a special file, or a second name for
the sign-in, or a directory on the way there is a link. A run with `login/codex` says so with or
without the flag. Look at what it is and where it leads, remove
it outside the sandbox, and only then sign in again if the sign-in itself is gone: `codex login`
writes through a link.

```
asbx: ${state}/go is a link, which an earlier run may have left in a directory of asbx's own; ...
```

An earlier run replaced a directory in `${state}` with a link. The rules for it do not follow the
link, so the run cannot use that directory. Delete the link outside the sandbox.

```
asbx: CODEX_HOME is ${state}/codex, outside a throwaway home, so asbx writes no settings for Codex there, ...
```

`asbx` writes Codex's settings only into a throwaway home. With the real home, Codex's own sandbox
stays on and fails inside `asbx`'s: give Codex `-s danger-full-access` yourself, or use the built-in
default.

Claude Code interactively, in a throwaway home, starts as if for the first time at every run, and
checks its connection to `api.anthropic.com` first; if it reports that it cannot connect, look for
other refused hosts in the report, such as `platform.claude.com`, and add the ones you accept in an
overlay. `claude -p` does without them.

```
asbx: WARNING: the sign-in of Codex in ... names another account than before the run; ...
```

The run replaced the sign-in that `asbx` keeps with one of another account, or removed it. Sign in
again with the command the line gives, and look at what the run did.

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
