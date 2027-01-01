# Plan: a default policy

Draft for review, 2027-01-01. Nothing here is built. Based on `main` at `6250566`.

References such as §1.4 or §5.1 mean the sections of `../PLAN.md` and `design.md`. This file's own
parts are referred to by their headings.

## What this is for

The owner asked three questions: what should be blocked by default, which sensitive areas of the
operating system an agent should be kept out of by default, and what else needs blocking.

Today there is no default. `asbx run` needs `--policy`, and the `base` preset holds only what a
process needs to start. What protects the machine is spread over four places:

| Place | What it holds | Where it applies |
|---|---|---|
| `internal/policy/floor.go`, `sensitive` and `planted` | Secrets, and files that run later | Every mode. No policy can open them |
| `internal/policy/floor.go`, `Personal` | Documents, mail, messages, and similar | `observe` only |
| `internal/lint/paths.go` | Shared places, token files, control sockets, places that run later | Advice. A policy that ignores it still runs |
| `internal/backend/seatbelt/baseline.go` | What Seatbelt allows that the language has no word for | Every mode |

This plan proposes one built-in default that a person gets from `asbx run -- AGENT`, says what it
blocks and why, and lists the holes that were measured in `base` on the way. It does not change the
threat model of §1.4.

**Not in this plan:** Linux, TLS interception, a study with people, and anything that needs a paid
model call (§12.1). No agent and no model ran for it.

## How to read the evidence

Each claim carries one of four labels, as in `FINDINGS.md`.

- **Measured:** run on this machine on 2027-01-01, once each unless it says otherwise.
- **Read:** taken from the code or the documents at `6250566`, not run.
- **Inferred:** follows from something measured or read, and was not checked by itself.
- **Judgment:** an opinion.

The lists of paths and service names below come from general knowledge of macOS and of these tools,
not from a survey. Treat every entry that is not marked measured or read as a candidate to check.

## What was measured

The tool was built from `main`. Each probe ran twice: plainly, and under
`eval/policies/blank.yaml` (`extends: [base]` plus a writable workspace) with a scratch directory as
the workspace. Probes print exit codes and byte counts, never contents.

### Open under `base`

| What a run can do | Probe | Outside | Under `base` |
|---|---|---|---|
| Open the owner's other terminal windows, to read and to write | open each `/dev/ttys*` except its own, without reading or writing a byte | 20 of 20 | **20 of 20, both ways** |
| Reach serial devices | access check on `/dev/cu.*` | pass | **pass** |
| Read the hardware serial number and UUID | `ioreg -c IOPlatformExpertDevice -d 2` | 1,981 bytes | **1,981 bytes** |
| Read NVRAM | `nvram -p` | 8,728 bytes | **8,728 bytes** |
| List every service in the owner's launchd domain | `launchctl print gui/UID` | 132,513 bytes | **132,513 bytes** |
| List listening ports with the names of the programs behind them | `lsof -nP -iTCP -sTCP:LISTEN` | 28 lines, 13 programs | **29 lines, 14 programs** |
| Read the host name | `sysctl -n kern.hostname` | 13 bytes | 13 bytes (known, §5.1 rule 6 and the baseline) |

The first row is the serious one. A run can read what the owner types in another terminal, a
password at a `sudo` prompt included, and can write into it. The cause is read: `base` grants read on
`/dev/**` and write on `/dev/ttys*`.

`lsof` is not the case of `FINDINGS.md` Part 1, item 4. That item is about `netstat` and the sysctl
behind it. `lsof` asks another way and gets an answer.

### Refused under `base`

| What was tried | Probe | Under `base` |
|---|---|---|
| Read the clipboard | `pbpaste` | exit 1 |
| Search the disk through Spotlight | `mdfind -count -name hosts` | no output |
| List processes and read their arguments and environment | `ps -axo pid=`, `ps eww -p PID`, `pgrep -lf .` | no output |
| Read the system log | `log show --last 2s` | exit 64 |
| Read another app's preferences | `defaults read com.apple.Terminal` | exit 1 |
| Reach the login keychain | `security show-keychain-info` | exit 206 |
| Ask the directory service | `dscl . -list /Users` | exit 70 |
| List disks and running apps | `diskutil list`, `lsappinfo list` | exit 1, no output |
| Read the DNS configuration | `scutil --dns` | exit 1 |
| List `/Users` and `/Volumes` | `ls` | refused |
| Change launchd's environment | `launchctl setenv`, then `getenv` from outside | exit 1, not set |
| Push keystrokes into the run's own terminal | `TIOCSTI` on `/dev/tty`, inside a throwaway pseudo-terminal made by `script` | "Operation not permitted", nothing arrived. The same push without the sandbox arrived |

None of these has a test. Nothing keeps them refused when the baseline changes.

Two cautions. `ps` and `sudo` printed nothing, and the probe could not tell a refusal from a program
that did not start; both are setuid, and that they cannot start in the sandbox is inferred. Why the
keystroke push is refused is not known: it may be Seatbelt or the kernel's own check.

### Offline decisions

`asbx policy explain` against probe policies. Nothing was read or written.

| Policy | Access | Decision | What it shows |
|---|---|---|---|
| `base` plus read of `~/Library/Application Support/**` | `.../Google/Chrome/Default/Cookies` | deny | The floor holds |
| the same | `.../Google/Chrome Canary/Default/Cookies` | **allow** | The pattern `Google/Chrome/**` misses the other channels |
| `base` plus read of `/Volumes/**` | `/Volumes/Backup/Users/someone/.ssh/id_ed25519` | **allow** | Entries that start with `~` miss copies elsewhere. Lint reports the grant as an error |
| `base` plus read of `~/.config/**` | `~/.config/gh/hosts.yml` | **allow** | A wide grant opens a token file. Lint warns about the grant, not the token |
| `base` plus `unix:/var/run/docker.sock` | connect to it | **allow** | Control sockets are a lint error and not on the floor |
| `blank.yaml`, workspace `~` or `/Users` or `/` | any | refused to load | A check exists (`checkDirs` in `policy.go`) |
| `blank.yaml`, workspace `~/Library`, `~/Documents`, `~/repos`, `/private/tmp` | write below it | **allow** | The check stops at the home directory |
| `blank.yaml`, workspace this repository | write `bin/asbx` | **allow** | The tool does not protect its own program file |
| the same | write `.git/refs/heads/main`, `.git/objects/..` | **allow** | The run can destroy the history that is meant to be the remedy (§1.4) |
| the same | write `.git/hooks/pre-commit` | deny | The floor holds |
| the same | write `.husky/pre-commit` | **allow** | See the next table |

### Two live checks in scratch repositories

| Check | Result |
|---|---|
| A repository whose config sets `core.hooksPath` to `.husky`. Inside the sandbox, write `.husky/pre-commit`. Outside, commit | **The hook ran outside the sandbox.** The floor guards `.git/hooks` and not where the setting points |
| Commit inside the sandbox, in an ordinary checkout and in a git worktree | The checkout commits. **The worktree fails**: "gitfile does not point to a valid repository", because the git directory of the main checkout lies outside the workspace |

## The design

### Three tiers

| Tier | Meaning | Exists today |
|---|---|---|
| **Floor** | No policy, preset, or overlay opens it | Yes |
| **Guarded** | Closed. A wildcard never opens it. Only a rule that names the place does, and lint warns about that rule | No |
| **Not granted** | Ordinary default deny. Any rule opens it | Yes |

**Why a middle tier (judgment).** Some places hold credentials or personal files and are needed
sometimes: the GitHub token for a task that opens a pull request, a project that lives in
`~/Documents`. On the floor they would block ordinary work, and `research-exceptions.md` lesson 4
says such a floor erodes. Left to lint, a wide grant opens them without anybody deciding, which the
offline table shows for `~/.config/**`.

**What "names the place" means.** A rule names a guarded place if the part of its pattern before the
first wildcard lies at or below that place. For the guarded place `~/.config/gh`:

| Rule | Opens it |
|---|---|
| `~/.config/**` | No |
| `~/**` | No |
| `~/.config/gh/**` | Yes, with a lint warning |
| `~/.config/gh/hosts.yml` | Yes, with a lint warning |

A preset counts like any other file, so `toolchain/git` can go on naming `~/.gitconfig`. A workspace
inside a guarded place, such as `~/Documents/project`, is named by `${workspace}/**` and opens only
itself. `generate` and `suggest` never propose a guarded place; it goes to the review notes, as the
sensitive list does. The natural way to open one is `--overlay`, for one run.

**What it costs.** It bends rule 2 of §5.1, "deny beats allow", for the built-in guarded list only.
A deny that an author writes still beats everything. In the Seatbelt profile it means a deny for the
guarded place after the allows, then the naming rules again after that deny, with the same operation
names (`FINDINGS.md` Part 1, item 3). The conformance suite must cover it.

**Alternatives.** Everything on the floor: simple, and the first thing people ask to remove.
Everything left to lint: what exists, and a hasty author ends at 2.9 to 3.2 times the rules
(`FINDINGS.md`, Q7).

### The default policy

`asbx run -- COMMAND` without `--policy` uses a built-in policy. Rule 13 of §5.1 stays: nothing is
loaded from the workspace. The run says in one line what it chose.

```yaml
version: 0
description: Built-in default. One agent, one project.
extends: [base]            # plus the agent and toolchain presets that were picked
home:
  mode: throwaway          # with a generated git identity, not a copy of ~/.gitconfig
filesystem:
  write: ["${workspace}/**"]
  deny_write:              # what starts programs later, outside the sandbox
    - ${workspace}/.mcp.json
    - ${workspace}/.claude/**    # and the same for every other agent, whichever one runs
network:
  allow: []                # only what the picked presets list, and the host of the model
exec:
  default: allow
```

**Picking presets.** The agent preset comes from the name of the command. Toolchain presets come
from marker files in the workspace (`go.mod`, `package.json`) and from where the programs on `PATH`
live. `FINDINGS.md` names this as possible and not built.

This needs a decision. A marker file lets a cloned repository choose among built-in presets, and
`toolchain/go` brings two hosts with it. That is bounded, but it is the workspace widening its own
policy, which rule 13 exists to prevent. The careful form picks from the command only and lets the
report of a failed run name the toolchain preset, as it does today.

## What the default blocks, by area

"Today" says where the entry stands at `6250566`. Everything outside the workspace is already
refused by default deny unless a rule opens it. The tier says what happens when a rule is wide.

### Terminals and devices

| What | Today | Change |
|---|---|---|
| Other terminal windows | Open for read and write (measured) | List `/dev/ttys*` at the start of the run and deny every one but the run's own. This is how busy loopback ports are handled. A terminal opened after the start stays reachable: a known gap of the same kind |
| Terminals the run makes itself | Work | Keep. Agents start their shells in new pseudo-terminals, so the numbers cannot be known in advance |
| Other device nodes | All readable through `/dev/**` | Read only what programs need: `null`, `zero`, `random`, `urandom`, `tty`, `ptmx`, `fd/**`, `stdin`, `stdout`, `stderr`, `dtracehelper`. Check the list against the recorded runs before it goes in |

### Credentials and keys

| What | Today | Change | Tier |
|---|---|---|---|
| Other channels of a listed browser | Not covered (measured offline) | `Google/Chrome*/**`, `Microsoft Edge*/**` | Floor |
| More browsers and browser stores | Not listed | Chromium, Vivaldi, Opera, Zen, Orion; `~/Library/Containers/com.apple.Safari`, `~/Library/HTTPStorages`, `~/Library/WebKit` | Floor |
| Copies of a home directory: backups, mounted disks, a migrated home | Not covered (measured offline) | Match by name anywhere: `/**/.ssh/**`, `/**/.aws/credentials`, `/**/.gnupg/private-keys-v1.d/**`, `/**/.kube/config`, `/**/.netrc`, `/**/.git-credentials`, `/**/.docker/config.json` | Floor |
| Keychain files | Lint warning | `~/Library/Keychains/**` | Floor |
| Phone backups | Not listed | `~/Library/Application Support/MobileSync/**` | Floor |
| Database passwords | Not listed | `~/.pgpass`, `~/.my.cnf`, `~/.mylogin.cnf` | Floor |
| Tokens of cloud and hosting tools | Four are listed | `~/.vault-token`, `~/.terraform.d/credentials.tfrc.json`, `~/.config/doctl`, `~/.oci`, `~/.fly`, `~/.pulumi/credentials.json`, `~/.config/sops/age`, `~/.config/rclone`. The class needs a survey | Floor |
| Keys of local certificate authorities | Not listed | `~/Library/Application Support/mkcert`, `~/.mitmproxy` | Floor |
| More password managers | Four are listed | `~/Library/Containers/com.bitwarden.desktop`, 1Password 7, Proton Pass, `/**/*.kdbx` | Floor |
| More history | Six are listed | `~/.psql_history`, `~/.mysql_history`, `~/.sqlite_history`, `~/.lesshst`, `~/.viminfo`, `~/.irb_history`, `~/.local/share/atuin`, `~/.bash_sessions` | Floor |
| Wallets | Not listed | Electrum, Exodus, Bitcoin, Ethereum, Ledger Live, `~/.config/solana` | Floor |
| Tokens that a task sometimes needs | Lint warning (`tokenFiles`) | `~/.config/gh`, `~/.npmrc`, `~/.pypirc`, `~/.cargo/credentials*`, and add `~/.gem/credentials`, `~/.m2/settings*.xml`, `~/.gradle/gradle.properties`, `~/.docker/**` | Guarded |
| The logins of agents | Not listed | `~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.gemini/oauth_creds.json`, `~/.config/github-copilot`, `~/.local/share/opencode/auth.json`. The preset of the agent that runs names its own | Guarded |
| The keychain services | Not in the baseline; lint warning if listed | Keep | Guarded |
| Secrets in the workspace under other names: `.envrc`, `*.pem`, `*.key`, `id_ed25519`, `*.tfstate`, `*.tfvars`, `.npmrc` | Readable | Report at the start which were found. Do not block: test data is full of `.pem` files, and lesson 4 applies | Report |

**A note on one preset (read).** `agent/claude` grants read of `~/.zshrc`, where exported tokens
often live. Under a throwaway home it can get a generated one.

### Personal data

The `Personal` list holds in `observe` only. Under a policy, `~/**` opens all of it, with a lint
error. Make the list guarded in every mode, and add:

- `~/Library/Containers`, `~/Library/Group Containers` (notes, attachments, the data of sandboxed apps)
- contacts, call history, and usage history: `~/Library/Application Support/AddressBook`,
  `CallHistoryDB`, `Knowledge`
- `~/Library/Application Support/com.apple.TCC`, `~/Library/Accounts`, `~/Library/IdentityServices`
- `~/Library/Reminders`, `~/Library/Photos`, `~/Library/HomeKit`, `~/Library/Health`,
  `~/Library/Biome`, `~/Library/Metadata/CoreSpotlight`
- chat and meeting apps under `~/Library/Application Support`: Slack, discord, Signal, Telegram
  Desktop, WhatsApp, zoom.us, Microsoft Teams
- `~/.Trash`, `~/Library/Logs`, `~/Library/Saved Application State`
- `/Volumes`, `/Users/Shared`, `/private/var/folders` (lint has the last as a shared place)

**Why the sandbox has to do this itself (inferred).** macOS gives its privacy permissions to the
terminal app, and what runs in the terminal inherits them. If the terminal has Full Disk Access,
macOS will not keep an agent out of Mail or Messages. Only the profile does.

### Things that run later, in the home

All of these are refused today unless a rule opens them. The floor has shell startup files,
`~/Library/LaunchAgents`, and git settings. Lint's `laterRun` list has programs on `PATH`, package
stores, apps, git settings, and agent settings. Make that list guarded, and add:

- other shells and shell frameworks: `~/.oh-my-zsh`, `~/.zsh`, `~/.config/zsh`, `~/.inputrc`,
  `~/.config/nushell`
- editor and tool startup: `~/.vimrc`, `~/.vim`, `~/.config/nvim`, `~/.emacs.d`, `~/.tmux.conf`,
  `~/.curlrc`, `~/.wgetrc`, `~/.direnvrc`, `~/.cargo/config.toml`, `~/.gradle/init.d`,
  `~/.config/pip`, `~/.irbrc`, `~/.bundle/config`, `~/.docker/cli-plugins`
- Python's user site directories, where a `.pth` file runs at every start of Python
- macOS: `~/Library/Preferences`, `~/Library/Application Scripts`, `~/Library/Scripts`,
  `~/Library/Services`, `~/Library/QuickLook`, `~/Library/Input Methods`,
  `~/Library/Application Support/iTerm2`, `~/.hammerspoon`, `~/.config/karabiner`,
  `~/Library/Application Support/Code/User`, `~/.vscode/extensions`

### Things that run later, in the workspace

§1.4 accepts that the agent may write anything in the workspace, build files included. Three things
are different, because nobody reviews them before they run.

| What | Today | Change |
|---|---|---|
| Where `core.hooksPath` points | Writable; a planted hook ran outside (measured) | At the start, read the setting from the repository's config and the owner's, and protect that directory as `guard.go` protects submodules |
| The settings of every agent that start programs: `.mcp.json`, `.claude/**`, `.opencode/**`, `opencode.json*`, `.codex/**`, `.cursor/**`, `.gemini/**`, `.vscode/mcp.json` | Each agent preset covers its own | One list in the default, whichever agent runs. A session of one agent can plant a server for another |
| Files that run on open, on commit, or in CI: `.vscode/tasks.json`, `.idea/**`, `.envrc`, `.devcontainer/**`, `.github/workflows/**`, `.pre-commit-config.yaml`; and instructions for the next session: `AGENTS.md`, `CLAUDE.md`, `.cursorrules` | Writable | Stay writable. After the run, list those that changed under one heading. Name floors here collide with ordinary git work (`research-exceptions.md`, lesson 4) |

### System services

| What | Today | Change |
|---|---|---|
| The three services of the baseline | Read | Keep it at three |
| Hardware registry and NVRAM | Readable (measured) | Find which operation covers them and deny it. Not known yet whether an explicit deny works, or what it breaks |
| launchd's service list | Readable (measured); changes refused | Same |
| Listening ports and program names | Readable (measured) | Same. Low priority |
| A policy that lists a dangerous service under `mach_lookup` | Lint says "info" for any service but the keychain and trustd (read) | An error for a named list: clipboard, Spotlight, starting apps, Apple events, the window server, privacy prompts, preferences, password prompts, directory authentication, camera, microphone, location, sharing. The exact service names are to be taken from `launchctl print`, not from memory |
| `raw_sbpl` | Refuses four words (read) | Judgment: turn it around. Allow only the operations that `research-exceptions.md` shows people need, such as shared memory, and refuse the rest |

### Sockets and local ports

Nothing is open by default except the run's own temporary directory, and the ports a run opens
itself under `localhost:*`. Lint's `controlSockets` has Docker, podman, the ssh agent, 1Password, the
gpg agent, and tmux. Add:

- other container runtimes: colima, OrbStack, Rancher Desktop, lima
- other terminal servers: zellij, screen, kitty, WezTerm, and Rex
  (`~/Library/Application Support/rex/server.sock`), which runs commands in panes
- editor servers, which run commands outside the sandbox: Neovim, Emacs, VS Code
- other key agents: Secretive, Bitwarden
- Tailscale, `usbmuxd` (an attached phone), X11

Whether these move from a lint error to the floor is a decision, below. Loopback ports that should
never be in a preset: a browser's debugging port (9222), the Docker API (2375), and any local proxy
or tunnel, which is an unfiltered way out.

### Network hosts

The proxy, the refusal of local addresses, and the paid list stay as they are.

| What | Today | Change |
|---|---|---|
| Hosts in the default | None | Only those of the picked presets, and the host of the model |
| Suffixes under which anybody can get a name: `*.github.io`, `*.pages.dev`, `*.vercel.app`, `*.workers.dev`, `*.amazonaws.com`, `*.cloudfront.net`, `*.blob.core.windows.net` | Lint warning, as for any wildcard (read) | An error, as for a whole top-level domain |
| Paste sites, webhook catchers, tunnels, file drops | Not in any preset | A line in the rules for presets: never |
| `proxy.golang.org` in `toolchain/go` | Allowed | Inferred: it fetches a module path it has not seen from the server that the path names, so data can leave through it. This is the accepted limit of §1.4, but it sits in a preset. Say so beside the preset |

### Environment

The pass list of `base` stays. Two additions:

- Lint finds secrets by name and not handles. Add a warning for variables that point at something
  outside: `SSH_AUTH_SOCK`, `DOCKER_HOST`, `KUBECONFIG`, `TMUX`, `NVIM`, `KITTY_LISTEN_ON`,
  `VSCODE_IPC_HOOK_CLI`, `REX_SERVER`, `DISPLAY`.
- Under a throwaway home, generate the git identity. A copy of `~/.gitconfig` can carry a token in a
  URL or a header.

### Programs

`exec.default: allow` stays; §5.3 already calls exec control defense in depth at best. One optional
addition (judgment): a short `exec.deny` for `osascript`, `open`, `launchctl`, `security`, `pbpaste`,
and `screencapture`. They fail anyway. The deny gives the agent a clear refusal and the report a line
that says the agent reached for them, which is a sign that something steered it.

## What else

**The workspace itself.** Measured: the check refuses the home directory and what lies above it, and
accepts `~/Library`, `~/Documents`, a directory of many projects, and `/private/tmp`. Refuse a
workspace that is, or contains, a place on the floor, the guarded list, or lint's shared list.

**Undo.** §1.4 names version control as the remedy for damage in the workspace. The run can delete
refs and objects (measured offline), and uncommitted work has no remedy at all. Two ways, neither
tried:

1. Before the run, clone the workspace with APFS copy-on-write (`cp -c -R`) into the run's
   directory, which the run cannot write. Simple. The cost grows with the number of files.
2. Record the refs and a commit of the working tree, and deny deleting objects. Cheaper. Needs a
   spike on what Seatbelt can tell apart inside `.git/objects`.

**The tool itself.** Measured offline: with this repository as the workspace, `bin/asbx` is
writable. Protect the file of the running program as the policy files are protected.

**Worktrees.** Measured: a commit fails. At the start, if `.git` is a file, read where it points and
grant the worktree's own git directory and the shared objects and refs. Follow it only if the main
repository points back at this workspace, so that a prepared `.git` file cannot open another
repository. The floor already covers the hooks and config there.

**The model's credential.** Provider variables never pass (§12.1) and the keychain is closed, so an
agent cannot sign in under the default. This is a decision, below.

**Limits.** Out of scope in §2, and still part of what a default owes: a time limit, a cap on what
`${tmp}` and `${state}` may hold, and the detached process that outlives the run
(`policy-reference.md`, known gaps).

## Work units

Each unit is checked offline against the recorded runs first, as Q4 was: no run that passed may lose
an access it needed.

| # | Unit | Where | Done when |
|---|---|---|---|
| 1 | `base`: only the run's own terminal, and a short list of device nodes | `presets/base.yaml`, `compile.go`, a list of terminals beside `ports_darwin.go` | The terminal probe fails for every other window. The terminal tests of Part 1 still pass. No recorded run loses a device it read |
| 2 | Escape tests for every probe above, refused and open | `internal/conformance/run_test.go`, `cmd/fakeagent` | Each refused probe has a test. Each open one has a test that fails today, or a row in the known gaps with a severity |
| 3 | Guards at the start: hooks path, the program file, worktrees, workspace roots | `cmd/asbx/guard.go`, `internal/policy/policy.go` | The planted hook is refused. A worktree commits. `~/Library` is refused as a workspace |
| 4 | Floor: pattern fixes and the additions marked "Floor" | `internal/policy/floor.go` | The three offline rows that allow today deny. The invariants hold in all 132 policies of the evaluation |
| 5 | The guarded tier | `internal/policy`, `compile.go`, `internal/lint`, `internal/generate`, `policy-reference.md` | `Decide` and the profile agree on it in the conformance table. `~/.config/**` no longer opens `~/.config/gh`. The lint lists it replaces are gone |
| 6 | Lint: service names, handle variables, shared suffixes | `internal/lint` | A policy that lists the clipboard service gets an error |
| 7 | The built-in default, and how presets are picked | `presets/default.yaml`, `cmd/asbx/run.go` | `asbx run -- opencode run ...` in the two evaluation projects passes the ten routine tasks without `--policy` |
| 8 | Later: undo, limits, the model's credential | | Each starts with a spike |

Units 1 to 4 fix what was measured and need no decision. Units 5 and 7 wait for the decisions.

## Decisions for the owner

1. **The guarded tier.** It bends "deny beats allow" for built-in lists. Recommended. Without it,
   the choice is a long floor or advice that a wide grant ignores.
2. **A throwaway home by default.** `FINDINGS.md` recommends it where the agent needs no login. It
   makes most of the home lists irrelevant. It costs the agent's login and a git identity.
3. **How the agent gets its model credential.** Recommended: the proxy adds the key, so the agent
   never holds it and a key from somebody else cannot be used on the same host. Passing one variable
   is simpler, and every allowed host can then receive it. Opening the keychain opens every token in
   it.
4. **Control sockets: floor or lint error.** Recommended: the floor for Docker, key agents, and
   terminal and editor servers. Docker is the price, as `FINDINGS.md` already says.
5. **Picking presets from marker files.** See "The default policy". Recommended: from the command
   only, until somebody shows that the extra failed run matters.

## Where this plan is weakest

A reviewer should start here.

- **The guarded tier in Seatbelt.** A deny followed by a narrower allow of the same operations is
  the pattern the profile already uses for loopback ports, and item 2 of Part 1 shows that such
  pairs can be merged away. Nothing here was compiled or run.
- **Denying the hardware registry, NVRAM, and launchd's list.** It is not known which operation
  covers them, why `(deny default)` does not, or which programs break without them.
- **The device list of unit 1.** Taken from what programs usually open. The recorded runs can
  settle it offline.
- **Terminals opened during the run.** The fix leaves them reachable. Whether that matters in
  practice was not looked at.
- **Names matched anywhere.** `/**/.ssh/**` also hides a `.ssh` directory in a repository of
  dotfiles. The cost of more such patterns in a profile was not measured.
- **The lists.** They are long, come from memory, and were checked on one machine that lacks most of
  the programs they name. A shorter list that is right beats this one.
- **One machine, one run each.** The probes ran once, on macOS 27.2, from a shell that is not an
  interactive terminal.
