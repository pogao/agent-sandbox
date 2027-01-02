# Security model

This page says what `asbx` is meant to stop, how, and where it falls short. Read it before you rely
on the sandbox. The known gaps are gathered in [one table](#known-gaps) with the severity the project
gives each; the [policy reference](policy-reference.md#known-gaps) has the reasons in full.

`asbx` is the result of a research project, it runs on macOS only, and it rests on Seatbelt, a
sandbox that Apple ships but does not document for outside use.

## What it is meant to stop

**In scope: an agent that does harm nobody intended.**

- By accident: it deletes, overwrites, or leaks something while trying to do its job.
- Because hostile content steered it: instructions hidden in a file, a web page, or a dependency
  tell it to read secrets, send data out, plant something that runs later, or damage things outside
  the project.

`asbx` does not try to tell hostile instructions from honest ones. It limits what an agent can do,
whatever it was told.

| What is protected | What the sandbox must stop | How |
|-------------------|----------------------------|-----|
| Secrets: keys, tokens, credentials, shell history | Reading them | The [sensitive list](concepts.md#the-sensitive-list-no-rule-can-open), which no policy can open; the guarded list for credentials a task sometimes needs |
| The machine outside the workspace | Writing or deleting files; persistence through shell startup files, launch agents, scheduled jobs | Deny by default; the sensitive list forbids writing shell startup files and `~/Library/LaunchAgents`; starting jobs through launchd is denied |
| Code that runs later, outside the sandbox | Planting git hooks or git config | The sensitive list; the directory that `core.hooksPath` names is protected when the run starts; the guarded list covers programs on `PATH`, package stores, and editor and agent settings; the default preset keeps agent settings in the workspace read-only, refuses changes to editor, direnv, hook-manager, and dev-container files anywhere in the workspace, and names the build files, CI workflows, and agent instructions that the run changed; in a real home, the agent presets refuse what the agent's later sessions load as instructions or run |
| Other processes and apps | Signalling or controlling them; getting the system to start something unsandboxed | Signals only within the run; information about other processes denied; `open`, Apple events, and launchd jobs denied; the terminals of other windows denied |
| The network position | Reaching hosts that are not listed, the local network, other loopback services, name lookups that carry data, powerful local sockets, and other sites served from the address of a listed host | The proxy checks every host, and that the TLS handshake of a tunnel names it; the kernel allows no other connection to another machine; loopback only to listed ports; the resolver's socket is not allowed; control sockets are on the sensitive list |
| The policy | Editing it, or loading one that nobody chose | The policy files, the output directory, and the `asbx` program are write-protected for the run; nothing in the workspace is loaded as policy |
| Money | Calls to paid model providers | The proxy refuses them in every mode, and their credentials never reach the command ([below](#money-paid-model-providers)) |

**Accepted limits.** These are known and not closed:

- **Data can leave through any host the policy allows.** A model provider, a code host, or a package
  registry is also a way out. A list of hosts narrows exfiltration; it does not prevent it. `asbx
  policy lint` names the hosts where anyone with an account can receive data, and warns when the
  policy also lets the run read something worth taking.
- **The agent may do anything inside the workspace,** including writing build files, scripts, CI
  workflows, and instruction files that a person or another tool will use later. Its output needs
  review like any other code, and version control is the remedy for damage. The built-in default
  narrows this in two ways: files that editors and other tools act on by themselves, such as
  `.vscode/tasks.json` and `.envrc`, cannot be changed unless a rule names the file, and the run's
  last line names the build files, CI workflows, and instructions it changed, so that you know
  what to read first.
- **File names, sizes, and times leak** everywhere, because metadata is not controlled.
- **A determined adversary who knows this tool,** and flaws in Seatbelt or the kernel, are out of
  scope.

## How the protections were tested

The integration tests (`make integration`, see [Development](development.md#the-gates)) run harmless
probes with the fake agent under observe and under a policy, and each must fail: starting an app with
`open`, scripting another app with `osascript`, submitting a launchd job, signalling a process
outside the sandbox, looking up a name, connecting to a private-network address and to a loopback
port that another program uses, a hard link to a canary key and a read through it, writing a git hook
and git config, a shell startup file, a launch agent, and `~/.gitconfig`, and connecting (without
sending anything) to the ssh agent's and Docker's sockets where they exist. Other tests cover the
terminals, the system services, the control sockets, crafted file and host names in the log, and
forged reports. The results of the project's evaluation are in [FINDINGS.md](FINDINGS.md).

## Money: paid model providers

The proxy refuses these hosts and everything below them, in every mode and whatever the policy says,
before it resolves or connects to anything:

`anthropic.com`, `claude.ai`, `claude.com`, `openai.com`, `chatgpt.com`, `openai.azure.com`,
`cognitiveservices.azure.com`, `generativelanguage.googleapis.com`, `aiplatform.googleapis.com`, and
its regional endpoints `*-aiplatform.googleapis.com`, `openrouter.ai`, `mistral.ai`, `groq.com`, `x.ai`,
`deepseek.com`, `cohere.com`, `cohere.ai`, `together.ai`, `together.xyz`, `fireworks.ai`,
`perplexity.ai`, `cerebras.ai`, `githubcopilot.com`, `models.github.ai`, and `bedrock*.amazonaws.com`.

The run then prints a line in capitals, and the report lists the attempt as a paid model provider:

```
asbx: REFUSED 1 attempts to reach paid model hosts: api.anthropic.com:443
```

The credentials of those providers are removed from the environment of every run; the list is in
[Running agents](running-agents.md#the-environment). This is a rule of the project: development and
evaluation must cost nothing in model use. It also means that this build cannot run an agent against
a paid provider at all.

## Known gaps

Severities as the project rates them: **Medium** and **Low** are holes, ordered by how much they let
through; **Limit** is a thing the mechanism cannot see; **Accepted** is a limit of the threat model;
**Not a hole** is a difference that gives a run nothing. "Reference" names where the full text is.

### The sandbox

| Gap | Severity | Reference |
|-----|----------|-----------|
| An agent can build a git repository in an ordinary directory, such as `docs/`, without a `.git`. Git takes it for a bare repository, and `git status` there, outside the sandbox, runs a command from its config; many shell prompts call git by themselves. Run `git config --global safe.bareRepository explicit` once, outside the sandbox | Medium | [Known gaps](policy-reference.md#known-gaps) |
| A terminal window or tab opened after the run started can be opened by the run, to read what is typed there, a password included, and to write to its screen. Pushing keystrokes into it with `TIOCSTI` is refused; why is not known. Open the windows you need before a long run | Medium | [Known gaps](policy-reference.md#known-gaps) |
| A run can ask launchd for the owner's services, their programs and arguments, and the environment variables each is given. A service that gets a token through its environment gives it away. Keep tokens out of launch agents' `EnvironmentVariables` and out of `launchctl setenv` | Medium | [Known gaps](policy-reference.md#known-gaps) |
| A directory that holds several projects, such as `~/repos`, is accepted as a workspace, and a run there may write all of them. Run from the project itself | Medium | [Known gaps](policy-reference.md#known-gaps) |
| With a workspace write rule, a run can rewrite or delete the workspace repository's refs and objects under `.git`; only its hooks and config are protected | Medium | The default allows `${workspace}/**`; `asbx policy explain` shows `.git/refs/...` and `.git/objects/...` allowed and `.git/config` and `.git/hooks/...` on the sensitive list |
| With a deny such as `${workspace}/*/secret`, a directory that the wildcard stands for can be renamed to a place the deny does not cover, and the file read there. `lint` warns | Low | [Known gaps](policy-reference.md#known-gaps) |
| The hooks and config of a git submodule whose name holds a slash can be replaced by moving its directory away and back, if the submodule was added during the run | Low | [Known gaps](policy-reference.md#known-gaps) |
| A `.env` that is a symlink to a file with another name can be read, if it lies more than one level below the workspace or was made during the run. Deny the real file | Low | [Known gaps](policy-reference.md#known-gaps) |
| `localhost:*` does not cover ports that were in use when the run started, but does cover a service that starts later | Low | [Known gaps](policy-reference.md#known-gaps) |
| A repository nested in the workspace, with a `core.hooksPath` of its own, can get a hook planted there | Low | [Known gaps](policy-reference.md#known-gaps) |
| A run can read the host name | Low | [Known gaps](policy-reference.md#known-gaps) |
| A port opened under a `localhost` rule may be bound to all interfaces. An outside client could open a connection in a test, but no data arrived | Low | [Known gaps](policy-reference.md#known-gaps) |
| `exec.deny` matches a path, not a program: a copy has another path. It guards against accidents, not intent | Low | [Known gaps](policy-reference.md#known-gaps) |
| A process that starts its own session (`setsid`) keeps running after the run, still sandboxed but without the proxy. The same goes for background processes of an interactive run | Low | [Known gaps](policy-reference.md#known-gaps) |
| A rule such as `~/.local/**` lets a run change the Pythons that uv installed, which run later outside the sandbox. No preset allows it, and `lint` warns | Low | [Known gaps](policy-reference.md#known-gaps) |
| The handshake check reads only the first ClientHello. A second one, which a TLS 1.3 server may ask for, goes through unread, and a server that takes its name may serve another site at the same address. Go's TLS refuses a changed name there and BoringSSL ignores it; OpenSSL reads it again (looked up in their source, not measured) | Medium | [Known gaps](policy-reference.md#known-gaps) |
| A host of `network.encrypted_hello` takes an encrypted client hello, whose inner name the proxy cannot read, so a run can reach any site that the same front serves. Nothing is listed by default | Medium, for each entry | [Known gaps](policy-reference.md#known-gaps); `lint` warns (`encrypted-hello`) |
| Data can leave through any host the policy allows | Accepted | [Above](#what-it-is-meant-to-stop) |
| Build files, CI workflows, and the instructions an agent reads in its next session (`AGENTS.md`, `CLAUDE.md`) stay writable in the workspace. The built-in default names those that changed when the run ends | Accepted | `asbx log --watched` |
| With the real home, an agent preset lets the run read the agent's login and past transcripts, and write the state the agent keeps as it works, such as transcripts that a resumed session loads. What later sessions load as instructions or run is refused, and Claude Code's memory files and output styles are watched | Medium | [Known gaps](policy-reference.md#known-gaps); `lint` warns (`real-home-agent`) |
| Editor, direnv, hook-manager, and dev-container files are guarded only in the workspace; one built in `${tmp}` inside a new directory can be moved in below the top level | Low | [Known gaps](policy-reference.md#known-gaps) |
| Apple's `python3` and `ruby` cannot check the certificate of a host whose root is missing from the out-of-date `/etc/ssl/cert.pem`, and no program can check one from an authority that only your keychains trust. The system's check fetches addresses named in the certificate, around the proxy, so it stays denied; the report says so | Not a hole | [Troubleshooting](troubleshooting.md#a-program-cannot-check-a-tls-certificate) |
| A refused `access(2)` leaves no trace, so a program that checks a file before opening it just fails | Not a hole | [Known gaps](policy-reference.md#known-gaps) |
| In observe mode a git worktree cannot commit | Not a hole | [Known gaps](policy-reference.md#known-gaps) |
| Observe mode is not a boundary: the command reaches every public host and reads what the account can, apart from the sensitive list, the guarded list, and personal folders. It says so when it starts, withholds variables that look like secrets, and refuses the pasteboard, the trust services, and mounts | Accepted | Record only harmless tasks on content you trust; for an agent on content others wrote, start with `asbx run` and the built-in default |
| `uv cache clean` and `uv cache prune` fail in the sandbox, as does uv with a cache outside `${state}` and `${tmp}` | Not a hole | [Known gaps](policy-reference.md#known-gaps) |

### The package proxy

| Gap | Severity |
|-----|----------|
| The run can fetch any package hosted on an allowed code host straight from that host, past the proxy and its checks | Medium |
| The names of the packages a run asks for reach the public registries through the proxy, and a Go module path reaches the server it names | Low |
| `sum.golang.org` is reached directly when the policy allows it | Low |
| Whatever else the package proxy serves is reachable | Low |
| `policy check` and `suggest` read the policy file, not `--package-proxy` | Low |
| A package proxy that needs a token is not supported | Not a hole |
| Poetry, and cargo in some setups, are not pointed at the proxy; they fail closed | Not a hole |

Details in [Package proxy](package-proxy.md#limits).

### The access log

| Gap | Severity |
|-----|----------|
| An operation on a path longer than about 940 bytes is cut by the kernel and lost from the trace and the log, except under the workspace, `${tmp}`, `${state}`, and observe's writable directories, where it is logged as a cut denial | Medium |
| For `https`, the log has the host, time, and bytes, not the URL | Limit |
| At the default level, allowed file operations and allowed loopback connections are not logged | Limit |
| The arguments of programs are not recorded | Limit |
| The kernel can drop reports in bursts; lost heartbeats show most losses, not all | Low |
| An attempt on a name that does not exist leaves no entry, even under a denied directory | Low |
| A process that outlives the run is not logged after the run ends | Low |
| A request the proxy cannot read is answered 400 and not logged | Low |
| `asbx log --follow` on the log of a killed `asbx` waits forever | Low |
| A report that reads two ways is kept as an unparsed denial | Not a hole |
| The tag that marks the run's reports can be read from the profile file; knowing it lets a run do nothing more | Not a hole |
| The log is not signed against your own programs outside the sandbox | Not a hole |
| The log names files and hosts; it is mode 0600 | Not a hole |

Details in [The access log](access-log.md#what-the-log-cannot-tell-you).

### Other limits to know

- **No TLS inspection.** The proxy decides by host and port, and reads only the first message of
  TLS, to check that it names the host ([the handshake
  check](policy-reference.md#the-handshake-check)). It cannot see what is sent to an allowed host
  over `https`, nor a `Host` header inside TLS that names another site of the same server, nor a
  second ClientHello that a TLS 1.3 server asks for. It refuses an encrypted client hello, which
  browsers send by default, unless `network.encrypted_hello` lists the host; each entry lets a
  client reach any site of the same front, unseen. In observe mode it refuses no handshake, and
  logs what it found.
- **Metadata is visible everywhere.** A run can list names and read sizes and times of files it may
  not read.
- **Other programs on your machine are not sandboxed.** A file the agent writes in the workspace is
  trusted by whatever opens it later: your editor, your shell prompt, CI.

## Not built, and not decided

These are missing on purpose or not yet decided. Nothing here is promised.

- **The model credential under the built-in default.** How an agent should sign in under the
  default is undecided. The options the project weighed: the proxy adds the key to requests, so the
  agent never holds it and a key from elsewhere cannot be used on the same host; passing one
  environment variable, which is simpler but lets every allowed host receive it; or opening the
  keychain, which opens every token in it. None is built.
- **No time limit** for a run, and **no cap** on what `${tmp}` and `${state}` may hold.
- **No `exec.deny` in the default** for programs such as `osascript`, `open`, `launchctl`, `security`,
  `pbpaste`, and `screencapture`. You can add one to your policy; it guards against accidents only.
- **No report at the start** of a run of the secret-like files the workspace holds, and **no list
  after a run** of the CI, editor, and instruction files it changed. The access log of a run with
  `--log actions` holds every write, and version control shows every change.
- **`raw_sbpl` is not limited to a list of safe operations.** It is refused only when it mentions
  files, network, exec, `signal`, `lsopen`, `appleevent-send`, or `job-creation`, and `lint` counts
  every use.

## How far the lists were checked

- Most entries of the sensitive and guarded lists were written from knowledge of the tools they
  name, and checked on one machine that lacks most of those tools. A wrong path protects nothing.
- The probes that shaped the built-in default (terminals, launchd, the keychain, and others) were run
  once, on one macOS version, from a shell that was not an interactive terminal.
- Patterns that match anywhere, such as `/**/.ssh/**`, also hide a `.ssh` directory inside a
  repository of dotfiles:

  ```
  $ asbx policy explain --policy policy.yaml fs.read /private/tmp/ws/dotfiles/.ssh/config
  deny  fs.read /private/tmp/ws/dotfiles/.ssh/config
    built-in sensitive list: /**/.ssh/**. No policy can allow this.
  ```

## Reporting a difference between the log and the policy

The kernel enforces the compiled profile; Decide is what the policy means. The two are tested to agree
(see [Concepts](concepts.md#decide-and-why-the-profile-is-tested-against-it)), and every run checks
again. A difference shows up in three places:

- the report of the run has a group "blocked although the policy allows it (please report this)";
- the run's last line adds ", N where the sandbox did not do what the policy says (please report
  this)";
- `asbx log` marks the entries `DIFFERS FROM THE POLICY`, and the JSON has `"differs": true`.

A difference where the kernel allowed what the policy denies is the serious kind, and it can only be
seen in a run with `--log actions` or `--log all`.

To report one:

1. Find the entries: `asbx log DIR | grep DIFFERS`.
2. Ask Decide about one of them, with its kind and target as the log prints them:
   `asbx policy explain --policy FILE KIND TARGET`.
3. Note the macOS version (`sw_vers`) and the `asbx` commit (`git rev-parse HEAD` in your checkout;
   the trace header also records it as `asbx_commit`).
4. Reduce the policy to the rules that matter, and if you can, reproduce it with the fake agent (see
   [Development](development.md#the-fake-agent)).
5. Open an issue at [github.com/pogao/agent-sandbox](https://github.com/pogao/agent-sandbox/issues)
   with the log lines, the `explain` output, the policy, and the versions. Replace your home
   directory, user name, and project names in paths before you paste them: the log holds full paths.

The repository has no separate security contact.
