# Concepts

This page explains the ideas that the rest of the documentation takes for granted: what a policy
means, where it is enforced, what the tool records, and why the pieces fit together the way they do.
The exact keys, lists, and formats are in the [policy reference](policy-reference.md); this page
links to it instead of repeating it.

## The words used here

| Word | Meaning |
|------|---------|
| Command | What `asbx` runs in the sandbox: an agent such as `claude` or `opencode`, or any other program. Everything it starts runs in the same sandbox |
| Workspace | The project directory the command works in. It is the current directory unless `--workspace` names another. In policies it is `${workspace}` |
| Policy | One YAML file that says what the command may read, write, run, and reach. Everything else is denied |
| Preset | A policy that ships inside `asbx`, such as `base`, `toolchain/go`, or `agent/claude`. A policy names presets with `extends` |
| Overlay | An extra policy file given with `--overlay` for one run. It is never written back |
| Event | One distinct thing the command did or tried to do, such as reading a file or connecting to a host |
| Trace | The events of one run, in `trace.jsonl` in the run's output directory. The policy tools read traces |
| Access log | `access.jsonl`, beside the trace: one line per report, in time order, for people to read. See [The access log](access-log.md) |
| Decide | The function in `internal/policy/decide.go` that says, for one policy and one event, allow or deny and which rule decided |

## Three modes

| Mode | Command | What the sandbox does |
|------|---------|-----------------------|
| observe | `asbx observe` | Records almost everything and allows most of it, so that a policy can be drafted from what the command used. It is not a boundary, and says so when it starts |
| enforce | `asbx run` | Denies everything the policy does not allow |
| offline | `asbx policy ...`, `asbx trace summary`, `asbx log` | Runs nothing. Applies Decide to policies and recorded traces, or prints a log |

Observe mode is permissive, not unguarded. It runs with the owner's files on the owner's machine, so
even there:

- writes are allowed only in the workspace, the run's temporary directory, and the directories given
  with `--allow-write`;
- the network goes only through `asbx`'s proxy, and loopback only to ports the run opened itself;
- the [sensitive list](#the-sensitive-list-no-rule-can-open) is denied;
- starting programs outside the sandbox (`open`, Apple events, launchd jobs), the keychain services,
  the pasteboard, the services that check certificates, and mounting disks or disk images are denied;
- personal directories such as `~/Documents` and `~/Library/Mail` are hidden, unless the workspace lies
  in one of them, and so is every place of the [guarded list](#the-guarded-list-only-a-rule-that-names-the-place)
  that is kept from reading, such as `~/.config/gh` and `~/.npmrc`. A refused read of one is recorded,
  and `policy generate` names it for review;
- variables whose names look like secrets (`*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*KEY`, `*CREDENTIAL*`,
  an `AUTH` part, `DATABASE_URL`, `*_DSN`) or that point at a service outside (`SSH_AUTH_SOCK`, `TMUX`,
  and the like) are not passed. Their names are printed once; `--pass NAME` passes one.

The rest of the disk can be read, and every public host reached. That is why a recording should be
of a harmless task on content you trust. An agent reading issues, web pages, or a repository you did
not write should start under the built-in default with `asbx run`, and `asbx policy suggest` turns
what that run was refused into rules.

## The policy model

A policy is a list of allowances on top of a denial of everything. These rules hold for every
policy, preset, and overlay. The [reference](policy-reference.md#rules-that-always-hold) states them
as a numbered list; this section explains why each one is there.

### Deny by default

What no rule allows is denied: file reads, file writes, network connections, listening on a port,
and the system operations the policy language has no word for. The one setting you choose
explicitly is `exec.default`, which says whether programs that no rule names may start. `base` sets
it to `allow`, because denying it gains little: any allowed interpreter can run anything.

Environment variables follow the same rule: only those named in `env.pass`, or set with `env.set`,
reach the command.

### Deny beats allow

A `deny` or `deny_write` rule wins over every allow, whatever the order and whichever file it came
from. So a preset cannot be used to weaken a deny, and an overlay cannot remove one. There is no
"allow inside a deny".

### Write implies read

A path in `filesystem.write` can also be read. `filesystem.read` alone allows reading only.

### What a file rule covers

A rule covers file contents. Names, sizes, and times of files are visible everywhere, because
programs ask for them constantly and break without them. A rule also covers the way to its path:
the directories that lead to it can be listed, and created if the rule is for writing. That opens
nothing else in them.

### The sensitive list: no rule can open

`asbx` carries a built-in list of places that hold secrets or that run code later: SSH keys, cloud
credentials, keychains, browser profiles, shell history, every `.env` file, and so on (read and
write denied); shell startup files, launch agents, git hooks and git config (write denied). No
policy, preset, or overlay can allow them. In the source they are called the floor
(`internal/policy/floor.go`).

Because the list also forbids writing git config and hooks, `git init`, `git clone`, and `git config`
fail inside the sandbox. Do those steps outside.

The full list is in [the reference](policy-reference.md#the-sensitive-list). `asbx policy show
--resolved` counts its patterns.

### The guarded list: only a rule that names the place

Some places hold credentials or personal files that a task occasionally needs: `~/.config/gh`,
`~/.npmrc`, `~/Documents`, the logins of agents, package stores, programs on `PATH`, and more. They
are on the guarded list. A rule opens a guarded place only if it names it: `~/.config/gh/**` opens
`~/.config/gh`, while `~/.config/**` and `~/**` do not. This is the one bend in "deny beats allow": a
wide allow is denied inside a guarded place even though nobody wrote a deny. A deny still beats the
rule that names the place, and the sensitive list beats both.

The point is that a wide grant should not open such a place without somebody deciding. `policy lint`
warns about every rule that names one, and `generate` and `suggest` never propose one. The list is in
[the reference](policy-reference.md#the-guarded-list).

A policy can add places of its own with `filesystem.guard_write`, which work the same way for
writing, except that only a rule naming one file exactly, with no wildcard, opens it. The built-in
default puts editor, direnv, hook-manager, and dev-container files there
([reference](policy-reference.md#filesystemguard_write-filesystemwatch_write)).

### Control sockets

Some local services act for whoever connects to them: the Docker daemon, ssh and gpg agents,
password managers, terminal multiplexers, editor servers. Connecting to one would let the command
act as you, outside the sandbox. Their sockets are on the sensitive list, and when a run starts,
`asbx` also denies the sockets that `SSH_AUTH_SOCK`, `DOCKER_HOST`, `TMUX`, `NVIM` and the like name.
If such a variable names something that cannot be denied by name, the run does not start and asks
you to unset the variable. Loopback ports that act the same way, such as the Docker API on
`localhost:2375` and a browser's debugging port on `localhost:9222`, are lint errors.

### Overlays have the last word

A policy is merged from several sources in a fixed order:

1. the presets and files that `extends` names, first;
2. the policy file itself;
3. the overlays, in the order given;
4. for `asbx run --package-proxy`, the `packages.proxy` setting, after everything else.

Lists add up: every rule from every source applies. Single settings, such as `exec.default`,
`home.mode`, and `description`, are replaced by what comes later, so the policy file beats its
presets and an overlay beats the policy file. A preset only fills in what nothing else set, and never
loosens another preset: `exec.default` moves toward `deny` and `home.mode` toward `throwaway` when
presets disagree. Because deny beats allow, an overlay can add allowances and change settings, but
cannot lift a deny.

### Nothing in the workspace decides the policy

`asbx run` uses the policy files named on its command line, the files they extend, and nothing else.
It never loads a policy it finds in the workspace: a cloned repository must not bring its own
permissions. Without `--policy`, the built-in default picks presets from the command alone (see
[Running agents](running-agents.md#the-built-in-default)); a program that lies inside the workspace
picks none.

The run cannot change the files that decide it either: the policy file and everything it extends,
the run's output directory, and the `asbx` program are write-protected for the run, wherever they
lie. The files that agents act on in later runs, such as `.mcp.json` and `.claude/` in the workspace,
are `deny_write` in the default preset.

### The workspace is a project

`asbx` refuses a workspace that is, or holds, a home directory, a place on the sensitive or guarded
list, or a place that holds the data of many programs, such as `~/Library`, `~/.config`, or
`/private/tmp`. A project inside one of those is fine. See
[Troubleshooting](troubleshooting.md#the-run-refuses-the-workspace) for the messages.

## Kinds of events

Every operation the kernel or the proxy reports becomes an event with a kind and a target. The
policy tools, the reports, and `asbx policy explain` all use these names.

| Kind | What it is | Target | Decided by |
|------|------------|--------|------------|
| `fs.read` | Reading a file's contents, listing a directory, mapping a library | Path | `filesystem.read`, `filesystem.write` |
| `fs.write` | Creating, changing, renaming, or deleting | Path | `filesystem.write` |
| `fs.meta` | Reading names, sizes, and times | Path | Never controlled: always allowed |
| `net.connect` | A connection through the proxy, a loopback connection, or a Unix socket | `host:port`, `localhost:port`, `unix:/path`, or `direct:port` | `network.allow`, `network.deny` |
| `net.listen` | Listening on a port | `localhost:port` | `network.allow` with a `localhost` entry |
| `proc.exec` | Starting a program | Path of the program | `exec.*` |
| `platform` | Everything the policy language has no word for: Mach services, shared memory, system information | The raw operation and its argument | The fixed baseline, or `platform.macos` |
| `plumbing` | Traffic to the run's own proxy, or to a port given with `--plumbing-port` | `localhost:port` | Always allowed |

A `direct:PORT` target is a connection that ignored the proxy settings and went straight to another
machine. It is always denied: only the proxy reaches other machines.

The access log adds two kinds for the proxy: `net.close`, with the bytes of a connection when it
ends, and `net.http`, one line for a plain `http` request.

A trace stores what was observed (the raw operation, its argument, the verdict, the program), and
kind and target are derived when the trace is read. So old traces stay readable when the mapping
improves.

## Where the policy is enforced

Two mechanisms enforce a policy, and each has limits the other does not.

**The kernel.** `asbx` compiles the policy into a Seatbelt profile, writes it to a file named
`asbx-*.sb` in its temporary directory, and starts the command with `/usr/bin/sandbox-exec -f PROFILE`.
The kernel checks every file access, program start, socket, and system service lookup of the
command and of everything it starts. Children inherit the sandbox and cannot leave it. The profile
starts with `(deny default)`, adds the fixed baseline, the allow rules, and puts the denies last so
that they win. `asbx policy compile` prints it.

Seatbelt does not know host names: the kernel sees addresses and ports. So the profile allows no
connection to another machine at all, only loopback ports and Unix sockets.

**The proxy.** `asbx` starts an HTTP proxy on a random loopback port and points the command at it
with `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY` (and their lowercase forms). The proxy checks each
host and port against `network.allow` and `network.deny` and refuses the rest with status 403. It also:

- refuses paid model providers in every mode, whatever the policy says (see
  [Security model](security-model.md#money-paid-model-providers));
- refuses a name that resolves to this machine, a private or link-local network, or a network the
  machine is attached to, unless the policy lists the address itself;
- connects to the address it checked, so a second name lookup cannot give a different answer.

For `https` the proxy sees only the host and port of the tunnel, and the name of the site in the
first message of TLS, which must be that host ([the handshake
check](policy-reference.md#the-handshake-check)). It does not look further inside TLS, so it
cannot see or filter URLs, headers, or bodies of encrypted traffic. A program that ignores the proxy
variables cannot reach other machines at all, whatever the policy says: the kernel refuses its
connection.

Name lookups from inside the sandbox are denied too: they go through the system resolver's socket,
`/private/var/run/mDNSResponder`, which no preset allows, because a lookup can carry data out.
Programs that use the proxy do not need them: the proxy resolves names.

**The fixed baseline.** Some things the policy language cannot express, and every process needs
some of them. The backend allows a short fixed list in every profile (starting child processes,
metadata, `sysctl` reads, terminals, three system services, a few device controls) and explicitly
denies the hardware registry, NVRAM, and information about processes outside the run. The list is in
[the reference](policy-reference.md#what-the-backend-always-allows). Everything else of that kind is
denied; the report of a run only counts those denials, because most programs do without them.

## The throwaway home

With `home.mode: throwaway`, the command gets an empty home directory, made fresh under `/tmp` for
the run and deleted afterwards. `HOME` and the XDG config, data, state, and cache variables point
into it, and `~` in the policy means that directory. `home.copy_in` names files to copy in first; a
file on the sensitive list is refused. Unless `copy_in` brought one, `asbx` writes a `.gitconfig` with
a git identity of its own, so that commits work:

```
# Written by asbx for one run with a throwaway home.
[user]
	name = asbx agent
	email = agent@asbx.invalid
```

The real home is then hidden. Only rules written with a variable, such as `${realhome}/...` or
`${workspace}/...`, reach into it; a rule that spells out a path in the real home does not. A program
that finds the home without consulting `HOME` reaches for the real one and is denied.

The built-in default uses a throwaway home. A written policy uses the real home unless it says
`home: {mode: throwaway}`. The price of a throwaway home is the agent's login, which stays in the real
home (see [Running agents](running-agents.md#signing-in)).

## Decide, and why the profile is tested against it

Decide is a pure function: given a resolved policy and one event, it returns allow or deny, the
reason, and the rule that decided, with the file and line it came from. It does no input or output.
It is the single definition of what a policy means. Every offline command uses it:

- `asbx policy check` applies it to recorded traces;
- `asbx policy explain` applies it to one event you type;
- `generate` and `suggest` use it to know what a policy already covers;
- the access log names, for each entry, the rule that Decide says decided it.

But at run time the kernel decides, from the compiled profile, not Decide. The two are written
separately: Decide in Go, the profile in Seatbelt's language. If they drifted apart, every offline
answer would be wrong in a way nobody would notice, and the drift would be a security bug. So the
conformance tests hold them together:

- a table of about 230 operations in 20 groups, each with a policy and an expected verdict
  (`internal/conformance/testdata/conformance.yaml`), is checked through Decide in the ordinary unit
  tests;
- the same table is run by a scripted fake agent under the real sandbox in the integration tests,
  and every event of that run must have the verdict Decide gives.

At run time the same comparison continues: each entry of the access log carries `differs` when the
kernel did something other than what Decide says. The run's last line counts them and asks you to
report them. See [Development](development.md#the-conformance-table) for how the table works, and
[Security model](security-model.md#reporting-a-difference-between-the-log-and-the-policy) for what
to do with a difference.

## Reasons a decision can give

Decide names one of these reasons. They appear in `asbx policy explain`, in the access log's `by`
field, and in the groups of a run's report.

| Reason | Meaning |
|--------|---------|
| allow rule | A rule of the policy or a preset allows it |
| deny rule | A `deny`, `deny_write`, or one of `asbx`'s own protections (the policy file, the output directory, the hidden home) denies it |
| floor | The sensitive list, a control socket, or a paid model provider |
| guarded | Inside a guarded place, and no rule names the place |
| not needed | No rule allows it, and `not_needed` records that programs do without it |
| no rule | Nothing covers it. Nobody has decided yet |
| not controlled | File metadata and plumbing: always allowed |
| no vocabulary | A `platform` operation the language cannot name; the baseline decides |

The difference between "deny rule" and "no rule" matters when a policy is maintained. A denial by a
rule was decided by somebody. A denial that no rule covers is an open question, and only those ask
for attention. Writing a path into `not_needed` closes the question without allowing anything.
