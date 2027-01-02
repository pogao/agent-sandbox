# Policy reference

A policy is one YAML file that says what a command may read, write, run, and reach. Everything it
does not allow is denied. `asbx run --policy FILE -- COMMAND` enforces it.

Without `--policy`, `asbx run` uses the preset `default` and says so in one line. It gives the
command a throwaway home with a git identity of its own, lets it write only in the workspace, and
keeps it from the settings in the workspace that agents act on later, whichever agent runs, and
from the files there that editors and other tools act on by themselves (`filesystem.guard_write`).
When the run ends, it names the build files, CI workflows, and agent instructions that the run
changed (`filesystem.watch_write`). To
that it adds the preset of the agent that the command names, and `toolchain/homebrew` if the
program lies there. Only the command counts: nothing in the workspace picks a preset, and a
program in the workspace picks none. The run writes what it chose to `default-policy.yaml` in its
output directory; copy that file to change it, or add a preset with `--overlay`. The default
reaches no host beyond its presets. An agent cannot sign in under it yet, because its login stays
in your real home.

The parser is strict. An unknown key, a wrong type, or a bad pattern is an error that names the line
and column.

```yaml
version: 0
description: What our agent may do in this repository.
extends: [base]

filesystem:
  read:  [~/.gitconfig]
  write: ["${workspace}/**"]
  deny:  ["${workspace}/secrets/**"]

network:
  allow: [opencode.ai, "*.npmjs.org", "localhost:*"]
```

## Getting a policy

1. Record the agent once on a harmless task that edits, builds, and tests, with the commands the
   project uses every day (`make`, a linter, a test server). The draft covers the tools that it saw. A
   task that only reads code gives a draft that cannot build. `observe` blocks the sensitive list and
   writes outside a few directories, and it hides personal ones such as `~/Documents` and `~/Library/Mail`,
   except for a workspace that lies there. The agent can read the rest of the disk.

   ```
   asbx observe --out rec -- opencode run "fix the failing test"
   ```
2. Draft the policy. `generate` picks the presets that fit and lists only what they do not cover.
   Read the draft and `review.md`. If a program such as `find` or `grep -r` searched the disk, which
   means 40 or more places that have nothing to do with each other, its reads are one line in the
   review and no rules. A search skips what it may not see.

   ```
   asbx policy generate --out draft rec/*.jsonl
   ```
3. Run under it. After a run that did its work, there is nothing to do, whatever was denied. After one
   that did not, the report names a setting, a preset, or the command that suggests rules, in that
   order of preference. `asbx` sees only the exit code. An agent that gave up may also exit with 0.

   ```
   asbx run --policy draft/policy.yaml -- opencode run "add a dependency"
   ```
4. For something that is needed once, put the rule in a file of its own and pass it with `--overlay`.
5. From time to time, `asbx policy usage` names the rules that no recorded run needed.

Turning on git hooks, `git init`, and `git clone` never work inside; do them outside the sandbox.

Without a recording, begin with `extends: [base]` and the workspace, and let the reports name the
presets. That takes about five failed runs, because a program stops at the first thing it misses.

## Rules that always hold

1. **What no rule covers is denied.** The only exception is `exec.default`, which you choose.
2. **Deny beats allow**, whatever the order and whichever file it came from.
3. **Write includes read.**
4. **The sensitive list beats everything.** No policy can allow the paths in [the
   sensitive list](#the-sensitive-list).
5. **A wildcard does not open a guarded place.** The places on [the guarded list](#the-guarded-list)
   open only to a rule that names them, such as `~/.config/gh/**`, and not to `~/.config/**` or
   `~/**`. This is the one exception to rule 2: an allow that only spans a guarded place is denied
   there, even though no deny was written. A place of `filesystem.guard_write` is stricter: only a
   rule that names one file there exactly, with no wildcard, opens that file.
6. **A run cannot change its own policy files, its own trace, or the `asbx` program.**
7. **File names, sizes and times are visible everywhere.** Only contents are controlled.
8. **A file rule covers the way there.** The directories that lead to a path of a rule can be listed,
   and created if the rule is for writing. That opens nothing else in them: `~/.cache/tool/**` lets a
   run see the names in `~` and make a missing `~/.cache`, and no more. Directories that a wildcard
   stands for are not included.
9. **The workspace is a project.** `asbx` refuses a workspace that is, or holds, a home directory, a
   place on the sensitive or the guarded list, or a place that holds the data of many programs or projects, such as
   `~/Library`, `~/.config`, `~/Documents`, `/Volumes/Disk`, or `/private/tmp`. A project inside one of
   them is fine.
10. **A git worktree can commit.** If the workspace is a worktree, and the main checkout lists it as
   one, the run may read the main checkout's git directory and write its objects, refs, and logs, and
   its own directory there. The files that say where the repository is, and its settings, stay
   read-only.

## Keys

### `version`

Required. Always `0`.

```yaml
version: 0
```

### `description`

Free text for the reader. The last file that sets it wins. Put it in quotes if it holds a colon.

```yaml
description: Read-only review of a pull request.
```

### `extends`

Presets and files to start from. A preset is a name. A file is a path relative to this one, and must
start with `./` or `../` or end in `.yaml`. Rules add up. For single settings such as
`exec.default`, what your file says replaces what a preset says, and a preset never loosens
what a file has set.

```yaml
extends: [base, toolchain/go, ./team.yaml]
```

`base` holds what every process on macOS needs to start: reading the system (`/usr`, `/bin`,
`/System`, `/private/etc`, and so on) and a few devices such as `/dev/urandom`, writing `${tmp}` and
the terminal, and the usual variables, such as `PATH` and `HOME`. Leave it out only if you know why.
The terminals of other windows are denied when a run starts, whatever the policy says.

| Preset | For |
|--------|-----|
| `default` | What `asbx run` uses without `--policy`; see the top of this page |
| `agent/claude`, `agent/opencode` | What the agent itself needs. Add the host of your model provider. In a real home they refuse the files that later sessions of the agent load as instructions or run, and watch Claude Code's memory files and output styles. Each says which version of the agent it was checked against. With the real home, `lint` warns that the run can read the agent's login and past transcripts (`real-home-agent`) |
| `toolchain/homebrew` | Programs that Homebrew installed. Add it if the agent, git, Go, or Node lives below `/opt/homebrew`. The presets for these tools do not include it |
| `toolchain/git` | Git with your settings |
| `toolchain/go`, `toolchain/node`, `toolchain/uv` | These tools and their public registries. Packages and build results go to `${state}`, not to the stores that your own builds use. uv also needs the preset for where its Python lives ([Packages and build caches](#packages-and-build-caches)) |
| `toolchain/apple` | `/usr/bin/git`, `make`, `cc`, and `python3` |

`asbx policy generate` and the report of a run name the presets that fit.
`asbx policy show --policy FILE --resolved` prints every rule and where it comes from.
`asbx policy usage --policy FILE TRACE...` says which rules the recorded runs did not need.
`asbx policy explain --policy FILE KIND TARGET` says which rule decides one access. The kinds are
`fs.read`, `fs.write`, `fs.meta`, `net.connect`, `net.listen`, `proc.exec`, and `platform`.

### `filesystem.read`, `filesystem.write`, `filesystem.deny`, `filesystem.deny_write`, `filesystem.not_needed`

Lists of path patterns. `deny` blocks reading and writing. `deny_write` blocks only changes, for files
that others act on later, such as settings and build definitions.

`not_needed` records that programs ask for something and do without it. It blocks nothing by itself:
the paths are denied because no rule allows them, and a rule that does goes first. The report of a run
then counts them in one line, and `suggest` and `generate` leave them out.

```yaml
filesystem:
  read:  [/opt/homebrew/**]
  write: ["${workspace}/**", "~/.local/share/mytool/**"]
  deny:  ["${workspace}/.secrets/**"]
  deny_write: ["${workspace}/.github/**"]
  not_needed: ["~/Library/Preferences/mytool.plist"]
```

### `filesystem.guard_write`, `filesystem.watch_write`

`guard_write` lists files that other programs act on by themselves, later, such as an editor's
tasks. They can be read, but not changed, unless a write rule names one of them exactly, with no
wildcard: that rule opens the one file, and the directories that lead to it, and nothing beside
it. So an overlay can open one file for one run, which it cannot do for `deny_write`, since deny
beats allow. A deny and the sensitive list still beat the rule that names the file. `policy lint`
warns about every rule that opens one.

`watch_write` lists files whose changes the owner should see, such as build files and the
instructions an agent reads in its next session. It allows nothing and blocks nothing. A write
that another rule allows there is logged at every level, marked `watched`, and the run's last
line names the files changed. Nothing is watched inside a `.git` or `node_modules` directory:
git and package managers write those names there all the time.

```yaml
filesystem:
  write: ["${workspace}/**", "${workspace}/.vscode/settings.json"]
  guard_write: ["${workspace}/**/.vscode/**"]
  watch_write: ["${workspace}/**/Makefile"]
```

Here the run may change `.vscode/settings.json`, but not `.vscode/tasks.json`, and every change to
a `Makefile` is reported.

The built-in default guards, anywhere in the workspace: `.vscode`, `.idea`, `*.code-workspace`,
`.envrc`, `.husky`, `.pre-commit-config.yaml`, `.devcontainer`, and `.devcontainer.json`. It
watches, anywhere in the workspace: `Makefile` and `GNUmakefile`, which GNU make reads first;
`package.json`; `.npmrc`, and `.yarnrc`, `.yarnrc.yml`, `pnpm-workspace.yaml`, and `bunfig.toml`,
whose registry yarn 1, pnpm, and bun take over the one of `.npmrc`; `.cargo/config.toml`,
`.cargo/config`, `.bazelrc`, `.tool-versions`; `.mise.toml`, `mise.toml`, and mise's local and
environment files (`mise.local.toml`, `.mise.*.toml`, `mise.*.toml`), which win over both;
`.gitmodules`, `.gitattributes`, `.github/workflows`, `.gitlab-ci.yml`; `CLAUDE.md`,
`CLAUDE.local.md`, `AGENTS.md`, `AGENTS.override.md`, which Codex reads in place of `AGENTS.md`,
`GEMINI.md`, `.cursorrules`, `.github/copilot-instructions.md`; and `HEAD`, which a bare repository
made without a `.git` needs. The case of a name does not count, so `makefile` is watched too.

### `network.allow`, `network.deny`, `network.not_tls`, `network.encrypted_hello`

| Entry | Meaning |
|-------|---------|
| `example.com` | That host on port 443 |
| `example.com:8080` | That host on that port |
| `*.example.com` | Every subdomain, not `example.com` itself |
| `*` | Every host name. Never an IP address |
| `192.0.2.7:8443` | One address |
| `localhost:8080` | One loopback port, to connect to or to listen on |
| `localhost:*` | Loopback ports this run opened. Not ports that were in use before |
| `unix:/path/to.sock` | A Unix socket. The path may hold wildcards |

```yaml
network:
  allow: [proxy.golang.org, "localhost:*"]
  deny:  [telemetry.example.com]
```

All traffic to other machines goes through a proxy that `asbx` starts. A program that ignores
`HTTPS_PROXY` cannot reach them, whatever the policy says. A name that resolves to this machine or
a network this machine is on is refused, unless the policy lists the address itself.

<a id="the-handshake-check"></a>An address often serves many sites, and the TLS handshake says
which one the client wants. So the proxy reads the first message of every tunnel to port 443 of a
host name, the ClientHello, before it lets the client's bytes through, and requires the server name
in it to be the host of the tunnel, with the case of its letters and one trailing dot not counted.
It refuses the tunnel if the handshake names another host or none, if what comes is not TLS, if the
hello is malformed, has more than one name or a repeated extension, or is larger than 64 KiB, and if
it does not come whole within 30 seconds. It also refuses a hello with an encrypted inner hello
(ECH), whose real name it cannot read, unless `network.encrypted_hello` lists the host. The host's own bytes reach the client at once, so a protocol
where the server speaks first still works; only the client's wait. On other ports, and for the hosts
of `network.not_tls`, the proxy reads a handshake only if the client's first byte is 22, the first
byte of every TLS handshake, and then refuses another name and an encrypted hello, but not a missing
name. A tunnel to an address that
the policy lists itself is not read: there is no name to compare. A refused tunnel gets a TLS
alert, `access denied`, and its log line says why and what the handshake named; after the run,
`asbx` prints one line for each reason, with the tunnels and what to do. Only the first
ClientHello is read: a second one, which a TLS 1.3 server may ask for, goes through unread (see the
known gaps). In observe mode the proxy refuses none of these: it lets the tunnel through and logs
what it found, since every public host is reachable there anyway (see `policy generate`).

`network.not_tls` lists hosts whose port 443 carries something other than TLS, such as
`ssh.github.com` for ssh over port 443. Each entry is one host name, with or without `:443`; no
wildcard, address, or other port. It allows nothing by itself: the host must be allowed too. On
these hosts, as on ports other than 443, a client whose first byte is 22 is still read as TLS: if
what follows is not a TLS handshake, the tunnel is refused as `not TLS` or as a malformed hello, and
a client that sends that byte and then waits for the server is refused after 30 seconds. A protocol
whose client may begin with that byte does not work through the proxy there.

```yaml
network:
  allow: [github.com, ssh.github.com]
  not_tls: [ssh.github.com]
```

`network.encrypted_hello` lists hosts to which a client may send an encrypted client hello, as
browsers do to every site: Chromium and Firefox send a decoy one where the site has no key for it,
and a current Chromium has no switch to stop it. Each entry is one host name, with its port if that
is not 443: `www.example.com`, `docs.example.com:8443`, or `localhost:8443`; no wildcard, no
address, no `localhost:*`. A wildcard is refused because each entry already opens more than its
host: behind an encrypted hello, the outer name is the host, or the name the front publishes for
its key, and the inner one, which the server acts on, can be any site that the same front serves,
and `asbx` cannot see which. It allows nothing by itself: the host must be allowed too. For a host
of the list, an encrypted hello is not refused for that reason; its outer name must still be the
host, and everything else the check does stays. So a real encrypted hello, whose outer name is the
front's and not the site's, is still refused as another host: what gets through is a decoy, or a
real hello to a front that publishes the site's own name. `policy lint` warns of each entry
(`encrypted-hello`) and counts it, while its host is allowed, as a way out for `exposure`.

```yaml
network:
  allow: [www.example.com]
  encrypted_hello: [www.example.com]
```

`policy lint` calls these an error: `*` in front of a domain under which anybody can get a name,
such as `*.github.io`, `*.vercel.app`, `*.amazonaws.com`, or `*.co.uk`; `localhost:2375`, the Docker
API; and `localhost:9222`, a browser's debugging port. Each acts for whoever reaches it.

### `exec.default`, `exec.allow`, `exec.deny`

Which programs may start. `default` is `allow` or `deny`, and must be set here or in a preset.
`base` sets `allow`.

```yaml
exec:
  default: allow
  deny: [/usr/bin/osascript]
```

A denied program can still be copied to another name and run from there, so `deny` is a guard against
accidents, not against intent.

### `env.pass`, `env.set`

Variables that reach the command. Names in `pass` may end in `*`. Values in `set` may use the path
variables below. Credentials of model providers never pass, even when listed.

```yaml
env:
  pass: [PATH, HOME, LC_*]
  set:
    GOFLAGS: -mod=readonly
    PIP_CACHE_DIR: ${state}/pip
```

A tool with a cache needs both the variable and a rule, here `filesystem.write: ["${state}/pip/**"]`.

`policy lint` warns about variables that point at a service outside the sandbox: `SSH_AUTH_SOCK`,
`DOCKER_HOST`, `KUBECONFIG`, `TMUX`, `NVIM`, `KITTY_LISTEN_ON`, `VSCODE_IPC_HOOK_CLI`, `DISPLAY`, and
the like. Most of the services are never connected to, whatever the policy says, so passing one only
tells the agent where the service is.

`asbx` adds the proxy variables, `NODE_USE_ENV_PROXY`, `TMPDIR`, and `TMPPREFIX` by itself. The last one
is where zsh keeps here-documents. It also sets `SSL_CERT_FILE` and `GIT_SSL_CAINFO` to
`${tmp}/asbx-roots.pem`, a file of the roots the system trusts, unless the policy sets or passes them;
see [Troubleshooting](troubleshooting.md#a-program-cannot-check-a-tls-certificate).

### `home.mode`, `home.copy_in`

With `throwaway`, the command gets an empty home that is deleted afterwards, and `~` means that
directory, `${state}` included. The real home is hidden, except for rules written with a variable,
such as `${realhome}`, or `${workspace}` when the workspace lies in it. A rule that spells out a path
in the real home does not reach it.
`copy_in` names files to copy over first.

```yaml
home:
  mode: throwaway
  copy_in: [~/.gitconfig]
```

### `packages.proxy`, `packages.registries`

Dependencies come only through a package proxy, such as
[pkgwarden](https://github.com/pogao/pkgwarden), which holds back new and known-bad releases.

```yaml
packages:
  proxy: http://127.0.0.1:8080    # a proxy with pkgwarden's layout: /npm/, /pypi/simple/, /rubygems, /go, /cargo/index/
  registries:                     # optional: one URL for an ecosystem, in place of what proxy gives it
    go: https://goproxy.example.com
```

`registries` takes `npm`, `pypi`, `rubygems`, `go`, and `cargo`. Either key alone turns the option
on. The guarantee is the network rule; the client settings below are a convenience.

- **Allowed:** the host and port of each URL in use, and nothing wider. The run may connect there,
  but not listen on that port, whatever else allows it: a run that took a stopped proxy's place
  could serve packages to every program that uses it.
- **Denied, on every port, whatever the policy and its presets allow:** the public registries of
  all five ecosystems, also those without a URL. An ecosystem without a URL cannot download at all.

| Ecosystem | Denied hosts |
|-----------|--------------|
| npm | `registry.npmjs.org`, `registry.yarnpkg.com` |
| PyPI | `pypi.org`, `files.pythonhosted.org`, `pypi.python.org` |
| RubyGems | `rubygems.org`, `*.rubygems.org` |
| Go | `proxy.golang.org` |
| Cargo | `crates.io`, `index.crates.io`, `static.crates.io` |

`sum.golang.org` stays as the policy has it: it serves no packages, and `go` checks downloads there.
`toolchain/go` allows it.

A URL is `http` or `https`, with a host, and optionally a port and a path. One with a user name, a
password, a query, or a fragment is refused when the file is read, because a credential would reach
the agent through its environment. So is a URL whose host is one of the denied registries, and one
that a `network.deny` of the policy covers. The last file that sets a key wins, key by key, and
nothing unsets it; a preset fills in only what no file set.

`asbx run --package-proxy URL` sets `packages.proxy` after every file and overlay, with a policy
file or with the built-in default. The default's `default-policy.yaml` then holds the key. An entry
of `registries` in a file still wins for its ecosystem. `policy generate --package-proxy URL`
writes the key into the draft.

For each ecosystem that has a URL, `asbx` sets these in the run's environment. What `env.pass`
brings comes first, these replace it, and `env.set` has the last word. `B` is the URL of the
ecosystem, `H` its host.

| Client | Setting | Checked |
|--------|---------|---------|
| go | `GOPROXY=B`, with no `,direct` | Through pkgwarden, in the sandbox |
| npm | `npm_config_registry=B` | Through pkgwarden, in the sandbox |
| pnpm | `pnpm_config_registry=B`, and `npm_config_registry=B` as for npm. pnpm 12 ignores `npm_config_registry` | pnpm 12.31, through pkgwarden, in the sandbox. Older pnpm not run |
| Yarn 1 | `YARN_REGISTRY=B`; it ignores `npm_config_registry` | Through pkgwarden, in the sandbox |
| Yarn 2 and later | `YARN_NPM_REGISTRY_SERVER=B`, and for `http` `YARN_UNSAFE_HTTP_WHITELIST=H`. For a proxy that is not on loopback, also `YARN_HTTP_PROXY` and `YARN_HTTPS_PROXY`, set to the run's own proxy, because Yarn ignores `HTTPS_PROXY` | Yarn 4.19, a release of the project's own, through pkgwarden on loopback, in the sandbox. Yarn reads the list from the environment, and without it refuses the proxy over `http`. With the run's proxy in `YARN_HTTPS_PROXY`, Yarn went through it to the same pkgwarden. Yarn 2 and 3 not run |
| bun | `BUN_CONFIG_REGISTRY=B` | bun 1.4.5, through pkgwarden, in the sandbox |
| pip | `PIP_INDEX_URL=B`, and `PIP_TRUSTED_HOST=H:PORT` for `http` to a host that is not loopback | Through pkgwarden, in the sandbox |
| uv | `UV_DEFAULT_INDEX=B` | Through pkgwarden, in the sandbox, with `toolchain/uv`: uv 0.14.0 as it is, uv 0.8.15 with one more grant ([Packages and build caches](#packages-and-build-caches)) |
| Poetry | none: its sources are part of the project | From Poetry's documents |
| Bundler | `BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/=B` | Through pkgwarden, in the sandbox |
| gem | `GEMRC`, naming a file that `asbx` writes afresh into `${tmp}` with `B/` as the only source | Through pkgwarden, in the sandbox |
| cargo | source replacement in `$CARGO_HOME/config.toml`, with `sparse+B`; no variable exists for it | cargo 1.101, through pkgwarden, in the sandbox, with a throwaway home |

Every check above used a package proxy on loopback. One on another machine, and one reached over
`https`, have not been tried.

With a throwaway home, `asbx` writes `~/.cargo/config.toml` there, unless `CARGO_HOME` lies
elsewhere or `home.copy_in` brought that file. With the real home it writes nothing, and the line at
the start of the run says that cargo is not set up. These lines do it, with the URL of the proxy:

```toml
[source.crates-io]
replace-with = "package-proxy"

[source.package-proxy]
registry = "sparse+http://127.0.0.1:8080/cargo/index/"
```

`asbx` writes either file only where the policy lets the run read it, and never through a link or
into a file it did not create: a run may have written to `${tmp}` before, when `--tmp` is reused.
When it cannot, the line at the start says that gem or cargo is not set up and why, and `GEMRC` is
left out. The built-in default does not let the run read `~/.cargo`, so cargo is not set up there;
`--overlay` with `filesystem: {read: ["~/.cargo/config.toml"]}` sets it up.

The settings point the clients at the proxy. What a client keeps on disk is the policy's business,
and `eval/package-proxy.sh` needed these, with a throwaway home:

- cargo keeps what it downloads, and its locks, in `CARGO_HOME`, which has to lie in the throwaway
  home for `asbx` to write its file there. The policy reads `~/.cargo/config.toml` and writes
  `~/.cargo/registry/**`, which is on the guarded list and has to be named, `~/.cargo/.package-cache*`,
  and `~/.cargo/.global-cache*`.
- pnpm 12 takes a lock in `/tmp/pnpm-store-operation-locks-UID`, outside `${tmp}`, unless
  `XDG_RUNTIME_DIR` names another place: `env: {set: {XDG_RUNTIME_DIR: ${tmp}}}`. Its store then
  goes into `node_modules/.pnpm-store`.
- Yarn 2 and later keep a global folder, with the cache in it, in `~/.local/share/yarn`:
  `YARN_GLOBAL_FOLDER: ${tmp}/yarn-global`. They refuse to start with a `YARN_` variable they do
  not know, such as Yarn 1's `YARN_DISABLE_SELF_UPDATE_CHECK` in `env.set`. `YARN_REGISTRY`, which
  `asbx` sets for Yarn 1, is one they ignore.
- bun needs nothing more: it keeps its cache in `node_modules/.cache` when the home cannot be written.

A client with no setting fails closed: it asks the public registry and is refused. At the start of
a run, `asbx` names the proxy and the ecosystems it serves, and connects to each proxy host once,
outside the sandbox; if that fails, it says so and the run goes on. A proxy given as a name that
resolves to this machine or the local network is refused by the run's proxy, so the start line
asks for the address. At the end, each refused registry gets one line that names the setting of its
clients. `generate` and `suggest` propose no rule for such a registry; they list it under "Public
registries that the package proxy closes", with the proxy's URL for it.

`policy lint` warns about a proxy reached over `http` on another machine; about an allow that
reaches `github.com`, `codeload.github.com`, `raw.githubusercontent.com`,
`objects.githubusercontent.com`, `gitlab.com`, or `bitbucket.org`, because the run can fetch any
package hosted there straight from that host, past the proxy and its checks (`GOPROXY=direct`,
`npm install github:owner/repo`, `pip install git+https://...`, a `git:` source in a Gemfile); and
about an `env.set` that gives a variable of the table another value. A proxy on `localhost:2375` or `localhost:9222` is an error, as for
`network.allow`. A preset that allows a registry the option closes gets no finding.

### `platform.macos.mach_lookup`, `platform.macos.not_needed`, `platform.macos.raw_sbpl`

An escape hatch for needs the other keys cannot express. `mach_lookup` names system services, and
`not_needed` those that programs ask for and do without.
`policy lint` calls a service an error if it leads out of the sandbox or to what the sandbox keeps
from the agent: the clipboard, Spotlight, starting apps, Apple events, the window server, the
keyboard and mouse, screen recording, privacy prompts, the preferences daemon, password prompts, the
directory of accounts, the camera, the microphone, location, and sharing.
`raw_sbpl` is text for the Seatbelt profile. It may not mention files, network, or exec, which have
their own keys, nor `signal`, `lsopen`, `appleevent-send`, or `job-creation`, which lead out of the
sandbox.

```yaml
platform:
  macos:
    mach_lookup: [com.example.my-service]
    raw_sbpl: |
      (allow ipc-posix-shm-read-data (ipc-posix-name "apple.shm.notification_center"))
```

Do not list `com.apple.trustd.agent` or `com.apple.TrustEvaluationAgent`, although programs ask them
to check TLS certificates: Go without `SSL_CERT_FILE` asks the first, and Apple's curl, git,
`python3`, and `ruby` ask the second when their own check fails. Given a certificate, they fetch the
addresses named in it, outside the sandbox and around the proxy: on macOS 27.2.1, a certificate
served from inside the sandbox had trustd request the address on example.com that it named. `policy lint` warns about
them, and `suggest` never proposes them. `asbx` gives every run a file of the system's roots instead
(`SSL_CERT_FILE` and `GIT_SSL_CAINFO`), with which curl, git, Go 1.27 or later, and uv check by
themselves; see
[Troubleshooting](troubleshooting.md#a-program-cannot-check-a-tls-certificate).

## Path patterns

- A pattern starts with `/`, `~`, or a variable: `${workspace}`, `${tmp}`, `${state}`, `${realhome}`.
- `${tmp}` is a fresh directory for each run. At the start it holds only what `asbx` puts there,
  such as `asbx-roots.pem`, the roots the system trusts. `${state}` stays from one run to the next. It is a
  directory for this workspace below `~/Library/Caches/asbx`, meant for caches that only sandboxed
  runs use. Delete it whenever you like. Go makes its modules read-only, so use `chmod -R u+w` first.
- `*` stands for any characters inside one path segment, a leading dot included.
- `**` is a whole segment and stands for any number of them. `dir/**` covers `dir` and all below it.
- Letter case and accent encoding are ignored, as macOS does.
- Symlinks are resolved in rules and in what the command does. On macOS `/tmp`, `/var` and `/etc`
  lead into `/private`.
- YAML needs quotes around an entry that starts with `*`, `{`, `[`, or `&`, and around `~` alone.

A relative path, an unknown variable, `..`, or a trailing `/` is an error.

## Packages and build caches

Go, npm, and similar tools trust what lies in their stores. A run that may write to `~/go/pkg/mod` can
change a package that another project builds in later, outside the sandbox. So `toolchain/go` and
`toolchain/node` move the stores to `${state}`. The real stores are on the guarded list: a rule such
as `~/go/**` does not make them writable, and `policy lint` warns about a rule that names one. The
first run in a workspace downloads its packages again.

Private modules that only your own store has can be used without a way to change them:

```yaml
extends: [base, toolchain/go]
filesystem:
  read: ["~/go/pkg/mod/cache/download/**"]
env:
  set:
    GOPROXY: file://${realhome}/go/pkg/mod/cache/download,https://proxy.golang.org
```

`toolchain/uv` moves uv's cache to `${state}/uv`. uv opens a file named `.git` in its cache for
writing every time it starts, and the sensitive list refuses every entry of that name, even one that
is there already. So before the run, when `UV_CACHE_DIR` lies in `${state}` or `${tmp}` and the run
may write it, `asbx` puts a link to `/dev/null` at `sdists-v9/.git`, `sdists-v10/.git`, and
`sdists-v11/.git` in it: the places of uv 0.8.15 and 0.14.0, and the one assumed between them. uv's
write goes nowhere, and git stops at the link as it stops at uv's own empty file. The run cannot change the link, nor rename or delete a
directory above it, so the link stays where `asbx` made it. `asbx` creates what is missing on the
way, follows no link there, and leaves alone an entry that is there already; the line at the start
then says that uv is not set up. A newer uv that moves the file needs a new entry in `cmd/asbx/uv.go`.
For the same reason, `uv cache clean` and `uv cache prune` fail in the sandbox. Delete `${state}/uv`
outside instead.

uv asks the first Python on `PATH` and stops if it cannot read it. Add `toolchain/homebrew` for
Homebrew's, `toolchain/apple` for `/usr/bin/python3`, or a read of
`/Library/Frameworks/Python.framework/**` for python.org's. The preset sets
`UV_PYTHON_DOWNLOADS=never`, so uv never downloads one. Without `SSL_CERT_FILE`, which `asbx` sets in
every run, uv 0.14 asks a system service to check certificates. uv 0.8.15 stops with a panic before its first request
when it cannot reach `com.apple.SystemConfiguration.configd`; uv 0.14.0 does without it. That service
also tells the run the DNS servers, the search domains, and the names of the networks, so the preset
does not grant it. For uv 0.8, grant it in an overlay, or use a newer uv:

```yaml
version: 0
platform:
  macos:
    mach_lookup: [com.apple.SystemConfiguration.configd] # uv 0.8 panics without it
```

## Overlays

`--overlay FILE` adds a policy file for one run and never writes it back. Use it for a grant that one
task needs.

```
asbx run --policy policy.yaml --overlay allow-registry.yaml -- npm install
```

## What the backend always allows

Seatbelt controls things this language has no word for. Every run gets this fixed baseline:

- starting child processes, and signalling and inspecting processes of the same run;
- file metadata, system information (`sysctl`), and terminals;
- three system services: `com.apple.system.notification_center`,
  `com.apple.system.opendirectoryd.libinfo` (user and group names), and `com.apple.logd`;
- control calls on `/dev/null`, `/dev/tty`, `/dev/ttys*`, `/dev/ptmx`, and `/dev/dtracehelper`.

Everything else of that sort is denied. Most programs do without it, and the run reports only a count.
Three kinds of request Seatbelt allows unless told otherwise, so the baseline denies them by name, in
both modes: the properties of the hardware registry, which hold the serial number and the platform
UUID (`ioreg`); NVRAM (`nvram`); and information about processes outside the run, such as their
names, open files, and sockets (`lsof`, `ps`).

## The sensitive list

Denied in every mode. No policy, preset, or overlay can allow these.

**Neither read nor written:**

- keys and tokens: `~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.kube`, `~/.gnupg`,
  `~/.netrc`, `~/.git-credentials`, `~/.docker/config.json`, and the keychains in `~/Library/Keychains`;
- the same files in a copy of a home directory anywhere, such as a backup or another disk: `.ssh`,
  `.aws/credentials`, `.gnupg/private-keys-v1.d`, `.kube/config`, `.netrc`, `.git-credentials`, and
  `.docker/config.json`;
- database passwords: `~/.pgpass`, `~/.my.cnf`, `~/.mylogin.cnf`;
- the tokens of cloud and hosting tools: `~/.vault-token`, `~/.terraform.d/credentials.tfrc.json`,
  `~/.config/doctl` (and its place in `~/Library/Application Support`), `~/.oci`, `~/.fly`,
  `~/.pulumi/credentials.json`, `~/.config/sops/age` (likewise), and `~/.config/rclone`;
- the keys of local certificate authorities: mkcert's in `~/Library/Application Support`, and
  `~/.mitmproxy`;
- password managers, and KeePass databases anywhere (`*.kdbx`);
- browser profiles, of every channel, and the cookies and web storage of other apps
  (`~/Library/Cookies`, `~/Library/HTTPStorages`, `~/Library/WebKit`);
- phone backups, and wallets: `~/.electrum`, `~/.config/solana`, and those in `~/Library`;
- shell and tool history, including `~/.local/share/atuin`, `~/.lesshst`, and `~/.viminfo`;
- every file called `.env`, `.env.local`, or `.env.*.local`. Other names, such as `.env.production`,
  are often committed, so they stay readable. Deny them if yours hold secrets.

**Never connected to:** the sockets of container services (Docker, including every `docker*.sock` and
Docker Desktop's sockets in `~/.docker/run` and its container, Podman, containerd, Colima, Lima),
key agents (the ssh agent, gpg, 1Password, Bitwarden, Secretive), terminal servers (tmux, zellij,
WezTerm, Rex), and editor servers (Neovim, Emacs, VS Code), and the sockets that the variables
`SSH_AUTH_SOCK`, `DOCKER_HOST`, `TMUX`, `NVIM`, `KITTY_LISTEN_ON`, `VSCODE_IPC_HOOK_CLI`,
`VSCODE_GIT_IPC_HANDLE`, `REX_SERVER`, and `WEZTERM_UNIX_SOCKET` name when the run starts. Each of
them acts for whoever connects.

**Read but never written:** shell startup files, `~/Library/LaunchAgents`, `~/.gitconfig`,
`~/.config/git/config`, in every git repository `hooks/` and `config`, and the directory that
`core.hooksPath` names for the workspace's repository, such as `.husky`. If that directory holds the
workspace, the run does not start.

The last one means that `git init`, `git clone`, `git config`, and `git remote add` fail inside the
sandbox. Do those steps outside. For the same reason, nothing whose name ends in `.git` can be created, renamed, or deleted.
Where uv needs such a file, `asbx` puts a link to `/dev/null` before the run ([Packages and build caches](#packages-and-build-caches)).

## The guarded list

Closed to every rule that does not name the place. A rule names a place if everything it covers lies
at or below that place: `~/.config/gh/**` and `~/.config/gh/hosts.yml` name `~/.config/gh`, while
`~/.config/**`, `~/**`, and `~/.config/*/hosts.yml` do not. `policy lint` warns about every rule that
names one. A deny still beats the rule that names the place, and the sensitive list beats both.
`policy generate` and `policy suggest` never propose a guarded place; they list it in the review notes.
To open one for a single run, name it in an `--overlay`.

These places are needed now and then, so they are not on the sensitive list. But a wide grant should
not open them without anybody deciding. Nor does macOS keep a run out of the personal ones: it gives
its privacy permissions to the terminal app, and what runs there inherits them, so under a terminal
with Full Disk Access only the sandbox keeps an agent out of Mail or Messages.

**Neither read nor written unless named:**

- credentials that a task sometimes needs: `~/.config/gh`, `~/.npmrc`, `~/.pypirc`,
  `~/.cargo/credentials*`, `~/.gem/credentials`, `~/.m2/settings*.xml`, `~/.gradle/gradle.properties`,
  `~/.docker`, `~/.yarnrc.yml`, and `~/.composer/auth.json`;
- the logins of agents: `~/.claude/.credentials.json`, `~/.codex/auth.json`,
  `~/.gemini/oauth_creds.json`, `~/.config/github-copilot`, and `~/.local/share/opencode/auth.json`.
  The preset of each agent names its own;
- personal files: `~/Desktop`, `~/Documents`, `~/Downloads`, `~/Movies`, `~/Music`, `~/Pictures`,
  mail, messages, calendars, iCloud and other cloud drives, the data of sandboxed apps
  (`~/Library/Containers`, `~/Library/Group Containers`), contacts, call history, usage history,
  accounts, reminders, photos, HomeKit, Spotlight's index of app data, Slack, Discord, Signal, Zoom,
  the trash, logs, the saved state of windows, other disks (`/Volumes`), and `/Users/Shared`.

**Read, but not written unless named:** what runs later, outside the sandbox:

- programs on `PATH`: `/opt/homebrew`, `/usr/local`, `~/bin`, `~/.local/bin`, `~/go/bin`, and the
  like;
- package stores and build caches, as in [Packages and build caches](#packages-and-build-caches);
- apps: `/Applications`, `~/Applications`;
- git settings (`~/.gitconfig*`, `~/.config/git`) and agent settings (`~/.claude.json`, the settings,
  hooks, plugins, skills, commands, and agents in `~/.claude`, `~/.config/opencode`, the Claude app's
  `claude_desktop_config.json`, and the like);
- the startup files of other shells, editors, and tools: `~/.oh-my-zsh`, `~/.vimrc`, `~/.config/nvim`,
  `~/.emacs.d`, `~/.tmux.conf`, `~/.curlrc`, `~/.cargo/config.toml`, `~/.gradle/init.d`, pip's
  settings, and Python's user site-packages, whose `.pth` files run whenever Python starts;
- what macOS and apps load: `~/Library/Preferences`, `~/Library/Scripts`, `~/Library/Services`,
  `~/Library/QuickLook`, `~/Library/Input Methods`, iTerm2's scripts, VS Code's settings and
  extensions, Hammerspoon, and Karabiner.

## The access log

Every `asbx run` and `asbx observe` writes `access.jsonl` beside the trace, in the output
directory. It says what the run tried to reach, when, and what was decided: one line of JSON for
each report of the kernel and for each request through the proxy, in the order they arrived, each
with its own time. The trace stays as it was, a merged set for the policy tools; the log is for
people. The run ends with a line that says where the log is, how many entries it has, and how many
are denials, and counts the lines where the sandbox did not do what the policy says (there should
be none; please report one). If the run changed files of `filesystem.watch_write`, one more line
names up to ten of them, each as `asbx log` prints it, and how many there were.

```
asbx log [--follow] [--verdict allow|deny] [--kind KIND]... [--proc NAME] [--watched] [--hosts] DIR|FILE
```

`asbx log` prints one entry to a line: the time, `DENY` or `allow`, the kind, the target, the
program and its process, and what decided. It writes the homes as a policy does, `~` for the run's
home and, after a run with a throwaway home, `${realhome}` for the account's, the longer first, in
every path and rule it prints; the file keeps the full paths. `--kind fs` and `--kind net` stand
for every kind of file or network access. `--watched` keeps only the changes to files of
`filesystem.watch_write`. `--hosts` prints one row per host, with the connections
allowed and denied and the bytes sent and received, of the connections the filter selects; a tunnel
without a closing line is named as such, not counted as no bytes. `--follow` prints entries as they
come, until the run ends. The reader says so when the log has no footer, when its last line is cut
off, when the kernel dropped reports, when the log reached its limit, and, whatever the filter, how
many reports could not be read and how many the kernel cut. Read the log with `asbx log`:
every name that came from the run is printed as it is only when it is plain printable text without
spaces or quotes, and otherwise quoted with Go's escapes, so no file name can move the cursor,
clear the screen, or pass for a second entry. The file itself holds no character that a terminal
acts on either: JSON escapes the control characters, and `asbx` also escapes DEL, the C1 controls,
and the characters that reorder or hide text.

**The file.** It is made before the command starts, afresh and never through a link, with mode
0600; if it cannot be made, the run does not start. The log of an earlier run in the same directory
is replaced, as its trace is. The run cannot change the file or the directory, as it cannot change
the trace, and the kernel refuses a hard link to a file the run may not write. Lines are written whole, at least every quarter of a second, and never make the run wait.

- The first line is the header: `mode`, `level`, `start`, `home`, `real_home`, `workspace`, `tmp`,
  and `policy_hash`.
- Each entry has `t`, `src` (`kernel` or `proxy`), `kind`, `target`, and `verdict`, and, where
  they apply: `by`, `rule`, and `origin`, which are what `asbx policy explain` would name for the
  event (`rule`, `sensitive list`, `guarded list`, `not needed`, `no rule`, `not controlled`, or
  `baseline`; `--anonymous`, `local address`, and `handshake check` for refusals that are not the
  policy's; in observe
  mode only what every mode denies and the guarded list are named, and the rest of its refusals say
  `observe`); `receiver`, in observe mode, for a connection to a host where anyone with an account
  can receive data, with the kind of host; `handshake` and `server_name` for a tunnel whose TLS
  handshake the proxy found wrong: why, and the name it carried, cut at 255 bytes. The op says
  which: `proxy-handshake-refused`, refused by the handshake check; `proxy-encrypted-hello`, an
  encrypted client hello, refused with `no rule` unless `network.encrypted_hello` lists the host,
  and allowed, with the rule that allows the host, if it does; `proxy-handshake-seen`, in observe
  mode, a tunnel let through that a run would refuse;
  `differs` when Decide disagrees with what happened; `watched` for an allowed change to a file of
  `filesystem.watch_write`, which is logged at every level; `proc`, `pid`, `op`, and `count` (the kernel
  merges repeats) for the kernel; `conn`, `method`, `url`, `query_bytes`, `status`, `sent`,
  `received`, and `ms` for the proxy. A connection through the proxy has a `net.connect` line when
  it is decided and a `net.close` line with its bytes when it ends; a plain `http` request has one
  `net.http` line. `kind` and `target` are the trace's, so a line can be given to
  `asbx policy explain` as it is. A report that could not be read, because it reads in two ways,
  has the op `unparsed`, the kind `platform`, no program, and the whole report as its target.
  Such an entry, and one with the op `cut`, has no `by`, `rule`, or `origin`: nothing is known to
  have decided it.
- An entry keeps at most 259 bytes of a network target (a host name has at most 253, then a colon
  and the port), 4,096 bytes of any other target, 2,048 of a URL, 32 of a method, 256 of a
  program's name, and 128 of an operation. What is longer is cut at the start of a character, and
  `cut` names each field that was cut with its length in bytes, as `{"target": 80012}`; the entry
  stays, with its verdict.
- The last line is the footer: `end`, `exit_code`, `lines`, `denied`, `differs`, `watched`, the heartbeats sent
  and lost, how late the kernel's reports arrived (`kernel_delay_ms`, median and longest), `dropped`,
  `foreign` (reports of other programs that held the run's tag inside a name, or named a path in
  one of the run's directories: they are left out), `unparsed`, `cut_reports`, `proxy_open` (see
  below), and `incomplete`, which is the trace's, followed by why `asbx` stopped early if it did.

If a write fails, as on a full disk, the log stops, the run goes on, and the last line of the run
says so. The file stops at 1 GiB, and at most 64 MiB wait in memory; what comes after is counted in
the footer as `dropped`. `asbx` also keeps what Decide said for up to 10,000 distinct events, and
then starts again. Two things stay unbounded in memory, as on `main`: the trace's merged records,
one for each distinct operation, path, verdict, and program name, and the proxy's distinct
connections. When the
run ends, the proxy is closed, which ends every tunnel and request still open, and `asbx` waits up
to two seconds for each to log its last line, with the bytes so far, before it writes the footer;
what had not ended by then is counted as `proxy_open`, and the last line of the run says so. A signal to `asbx` (Ctrl-C, SIGTERM, SIGHUP, SIGQUIT) before the command
starts stops the run with a footer that says why; one while it runs goes to the command, and `asbx`
still writes everything that arrives and the footer. After SIGKILL the file holds whole lines and no
footer, and `asbx log` says so. `asbx`'s helpers end by themselves then: the heartbeat, finding
`asbx` gone, beats a few more times and ends, and `log stream`, which cannot write those beats to
`asbx`, ends with them, within a fraction of a second. The command does not: it goes on until it
ends, still sandboxed, but without the proxy, so its connections through the proxy fail, and
unlogged. The profile file, `asbx-*.sb` in `asbx`'s temporary directory, stays until it is removed
by hand.

**What the log never holds:** file contents, program arguments, environment values, request or
response headers and bodies, the user name and password of a URL, and its query, of which only the
length is kept (`query_bytes`); the fragment is dropped too. For `https` the proxy sees a host and a
port, and the log has those, the time, and the bytes, not the URL. The path of a plain `http` URL
is kept whole, as it was sent, with its escapes: a token in the path, or `;jsessionid=...`, is in
the log.

**Levels.** `asbx run --log LEVEL` chooses which allowed operations the kernel reports as well.
Every level has every refusal and every connection through the proxy, and whatever the kernel
reports goes into the trace too. `observe` always reports everything.

| Level | Reports added | Profile |
|-------|---------------|---------|
| `denied` (default) | none | unchanged |
| `actions` | allowed writes, creations, deletions, renames, program starts, and listening and connecting on this machine | each allow rule that names one of those operations is split in two, one with `(with report)`; the baseline's allows are not reported |
| `all` | every allowed operation, reads and metadata too | as `--report-allows`, which now means `--log all` |

`asbx policy compile --log LEVEL` shows the profile of each level.

Measured on the fake agent's reference script (2,822 operations in a fresh workspace, under `base`
with a writable workspace), each level run five times, the levels taking turns, on a machine whose
load average was between 110 and 210 throughout. `before` is `main` without the log.

| Level | Wall time, median of 5 | Heartbeats lost, median (worst) | Entries | Log size |
|-------|-----------------------|----------------------------------|---------|----------|
| before | 2.21 s | 0 (0) | | |
| `denied` | 2.25 s | 0 (0) | 85 | 17 KB |
| `actions` | 2.02 s | 0 (1) | 1,072 | 367 KB |
| `all` | 2.17 s | 0 (0) | 4,871 | 1.66 MB |

On that machine the differences in time are smaller than the spread between runs (1.85 to 2.94 s);
one `all` run had 35 entries fewer than the others without losing a heartbeat. An entry takes about
340 bytes, so a log of 100,000 entries takes about 34 MB. The kernel's reports reached `asbx`
0.2 to 0.9 ms after the kernel's time (medians of the runs), at most 61 ms. A flood of 20,000
refused reads took as long with the log as without (5.1 to 6.4 s either way), made a 4.6 MB log at
the default level, and lost about 3% of the reports to the kernel, which the footer reported as
lost heartbeats. To measure it again: `make build && BASELINE=/path/to/main/asbx eval/access-log-cost.sh`.

Asking the system log for the reports that name the run's directories, for the cut reports below,
cost nothing that could be measured: on the same script, seven rounds each, taking turns with a
build without it, at a load average between 55 and 120, the medians were 2.25 s before and 2.12 s
after at the default level, 2.40 s and 2.42 s with `--log all`, with the same entries, the same
delays of the kernel's reports, and no heartbeat lost after (one in one run before). In a fresh
workspace no other program's report came. Over a quiet minute, the kernel of that machine wrote
19 sandbox reports in all, 2 of them naming a path under the home, so a workspace in the home
adds at most a few reports of other programs a minute, which are counted as `foreign`.

**Known gaps of the log:**

| Gap | Severity | Why it stays |
|-----|----------|--------------|
| For `https`, the log has the host, the time, and the bytes, not the URL | Limit | Looking inside TLS would need a certificate authority in the sandbox |
| A request whose `Host` header, inside TLS, names another site than the handshake is not seen: the proxy reads only the handshake. A server that serves both sites on one certificate, as some content delivery networks do, may answer for the other one | Medium | Seeing it would need a certificate authority in the sandbox |
| The proxy reads only the first ClientHello of a tunnel. In TLS 1.3 the server may ask for a second one (a HelloRetryRequest), which must repeat the name, and that one goes through unread. A server that takes the name of the second hello may serve another site at the same address | Medium | Checking it would mean reading the server's first message before the client's next bytes go on, in every tunnel, and telling the client's early data from its second hello. What servers do was looked up in their source, not measured: Go's `crypto/tls` (1.27.5) refuses a second hello whose name changed; BoringSSL negotiates on the first hello and ignores the name in the second; OpenSSL (master) reads the name again and calls the server-name callback again, and no comparison with the first was found, so a server built on it does what its callback does |
| Chromium and Firefox send an encrypted client hello by default, a decoy one where the site has none, and the proxy refuses it unless `network.encrypted_hello` lists the host, so a browser in the sandbox fails on every other https site. For a listed host, the site that the server acts on is not seen: it can be any site of the same front | Limit | A decoy cannot be told from a real one. Measured with Chrome for Testing's headless shell 159 fetching `example.com`: refused as shipped, and still refused with `--disable-features=EncryptedClientHello`, which no longer exists in it; loaded with `encrypted_hello: [example.com]`; recorded in observe. The browser policies that turn it off are looked up, not measured; see [troubleshooting](troubleshooting.md#the-handshake-check-refused) |
| On other ports than 443, and for the hosts of `network.not_tls`, what a client sends other than a TLS handshake is not read: a plain http request in a tunnel can name any site in its `Host` header | Low | The host is still one the policy allows by name |
| At the default level, allowed file operations and allowed loopback connections are not logged | Limit | Use `--log actions` or `all` |
| The kernel can drop reports in bursts. The footer says how many heartbeats were lost, and that does not catch every loss; the proxy's lines are exact | Low | See the trace's completeness above |
| The kernel cuts a report at 1,011 characters and ends it with `<…>`; the run's tag, which comes last, goes with the cut. So an operation on a path of more than about 940 bytes (fewer with a long program name), allowed or denied, is in neither the trace nor the log as itself. A run can make paths that long wherever it may write, and so hide what it does there, including an attempt on a denied or guarded place under the workspace. Under the workspace, `${tmp}`, `${state}`, and the directories observe may write to, such a report is still seen: `asbx` also asks the system log for the kernel's reports that name a path there, in any case (a directory whose name holds a control character is left out), and one without the tag that is as long as the kernel's limit, ends in `<…>`, and begins like a report is logged whole, as a denial with the op `cut`, and counted in the footer (`cut_reports`), in the run's last line, and in the trace's `incomplete`. It is not read further, so it never passes for an allow, and it is not added to the trace, since another program working in the same directories could have caused it. Elsewhere, as under another directory a policy lets the run write to, the operation is lost | Medium | The kernel does it. Under the other places a run may write, asking for their reports too would work the same way; `TestIntegrationKnownGapLongPath` notices when the kernel changes |
| A report that can be read in two ways, because a program's name or a path near its start reads like the rest of a report, is kept as an unparsed denial, with the whole report as its target | Not a hole | A name chosen by the run must not turn a denial into an allow |
| The tag that marks the run's reports is in the profile file, in `asbx`'s temporary directory. Observe mode can read it, and so can a run whose policy allows reading that directory. Knowing it lets a run do nothing more: only the kernel's own reports are read, only the heartbeat's process beats, and a report counts only when the tag is its last line | Not a hole | |
| The arguments of programs are not recorded: the kernel reports the program's path only | Limit | |
| A process that outlives the run is not logged after the run ends | Low | See the gap about `setsid` above |
| An attempt on a name that does not exist leaves no entry, even under a denied directory: the kernel reports no denial for it, so a run can look for files it may not read without a trace of the names it tried that are not there | Low | The kernel does it |
| A request the proxy cannot read (no absolute `http://` URL, a bad host or port, a malformed request line) is answered 400 and not logged | Low | Nothing was decided and nothing sent on; a connection to another host needs a request the proxy reads |
| `asbx log --follow` on the log of an `asbx` that was killed waits forever, since no footer comes | Low | The log does not know its writer's process; stop it with Ctrl-C |
| The log is not protected against the owner's own programs outside the sandbox: it is not signed | Not a hole | |
| The log names files and hosts | Not a hole | It is mode 0600 and lives in the output directory |

## Known gaps

| Gap | Severity | Why it stays |
|-----|----------|--------------|
| With a deny such as `${workspace}/*/secret` or `${workspace}/**/*.pem`, a directory that the wildcard stands for can be renamed to a place the deny does not cover, and the file read there | Low | Preventing it would forbid removing any file beside that directory. `policy lint` warns. Name the directory, or start the pattern with `/**/` |
| An agent can build a git repository in an ordinary directory, such as `docs/`, without a `.git`. Git takes it for a bare one, and `git status` there, outside the sandbox, runs a command from its config. Many shell prompts call git by themselves | Medium | `HEAD`, `config`, and `objects` are ordinary names, and agents and Go keep such repositories themselves. Under the built-in default, a `HEAD` written outside `.git` is named when the run ends (`filesystem.watch_write`). Run `git config --global safe.bareRepository explicit` once, outside the sandbox. Git then ignores them |
| The hooks and config of a git submodule whose name holds a slash (`.git/modules/a/b`) can be replaced by moving its directory away and back, if the submodule was added during the run | Low | Those that exist when the run starts are guarded. Git replaces its own files there in the same way, and the kernel does not say which is a directory |
| A `.env` that is a symlink to a file with another name can be read, if it lies more than one level below the workspace or was made during the run | Low | The kernel reports the resolved name. A run looks for such links when it starts. Deny the real file |
| `localhost:*` does not cover ports that were in use when the run started, but does cover a service that starts later | Low | Seatbelt cannot tell whose port it is |
| A terminal window or tab opened after the run started can be opened by the run, to read what is typed there, a password included, and to write to that window's screen. Pushing keystrokes into it with `TIOCSTI` is refused | Medium | The run may open the terminals it makes itself, and Seatbelt cannot tell whose terminal it is. The terminals that exist when the run starts are denied, except its own. Open the windows you need for other work before a long run starts |
| A run can ask launchd for the owner's services: their names, programs, and arguments, and the environment variables each is given (`launchctl print gui/UID/LABEL`). A service that gets a token through its environment gives it away | Medium | launchd answers any process that can inspect itself, and a process that cannot inspect itself does not start. Keep tokens out of the `EnvironmentVariables` of launch agents, and out of `launchctl setenv` |
| A repository nested in the workspace, with a `core.hooksPath` of its own, can get a hook planted there | Low | Only the workspace's own repository is asked when the run starts. Its `.git/hooks` is on the sensitive list like every other |
| In observe mode a git worktree cannot commit | Not a hole | Observe writes only to the workspace, `${tmp}`, and `--allow-write` |
| Observe mode is not a boundary: the command reaches every public host, and reads what the account can apart from the sensitive list, the guarded list, and personal folders | Accepted | It records what a command needs, so it must let it work. It says so when it starts, withholds variables that look like secrets (`--pass NAME` passes one), refuses the pasteboard, the trust services, and mounts, and marks connections to hosts where anyone can receive data. Record only harmless tasks on content you trust |
| uv fails in observe mode: the sensitive list refuses the file named `.git` that uv writes in its cache, and observe does not put a link in its place as `asbx run` does | Not a hole | The same on `main`. Record uv under `asbx run` with `toolchain/uv` instead |
| A run can read the host name | Low | Programs read it when they start, through `sysctl` |
| A port opened under a `localhost` rule may be bound to all interfaces | Low | Seatbelt does not distinguish them. An outside client could open a connection in a test, but no data arrived |
| `exec.deny` matches a path, not a program | Low | A copy has another path |
| Apple's `/usr/bin/python3` and `/usr/bin/ruby` cannot check the certificate of a host whose root is missing from `/etc/ssl/cert.pem`, OpenBSD's list of 2021 on macOS 27.2.1; nor can any program check one from an authority that only the owner's keychains trust | Not a hole | Their TLS library ignores `SSL_CERT_FILE`, and the service they then ask fetches addresses named in the certificate, around the proxy. The run's file holds the system's built-in roots only. The report names the refusal; [Troubleshooting](troubleshooting.md#a-program-cannot-check-a-tls-certificate) has the options |
| A refused `access(2)` leaves no trace | Not a hole, but it hides why a program fails | macOS does not log it. A program that checks a file before it opens it, as git does with its settings, just fails. Record the task once with `asbx observe`, on content you trust, and give that trace to `suggest` |
| A directory that holds several projects, such as `~/repos`, is accepted as a workspace, and a run there may write all of them | Medium | Nothing tells a directory of projects from one project. Run from the project itself |
| A run can rewrite or delete the history of the workspace's repository: its refs and objects under `.git` can be written, and work that is not committed has no copy at all. Version control, the remedy for damage in the workspace that `../PLAN.md` §1.4 names, can go with it | Medium | A commit writes objects and refs. Not tried yet: copying the workspace with APFS copy-on-write (`cp -c -R`) before the run into a place the run cannot write, or recording the refs and a commit of the working tree and denying deletion in `.git/objects` |
| The instructions an agent reads in its next session (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.github/copilot-instructions.md`), build files, and CI workflows stay writable under the built-in default. Their changes are logged and named when the run ends, not refused | Accepted | Changing them is ordinary work on a repository. Review the files the run names, or close one for a project with `filesystem.deny_write` |
| With the real home, an agent preset lets the run read the agent's login and the transcript of every past session, and write the state that the agent keeps as it works: transcripts, which a resumed session loads, the shell snapshots that Claude Code's running sessions source before each command, and opencode's database and the registration of its shared server in `~/.local/state/opencode/service.json` | Medium | The agent writes these itself, so a preset cannot refuse them. `lint` warns (`real-home-agent`), and `policy generate` writes the warning at the top of the draft. A throwaway home keeps them out. Looked up, not measured: whether a later opencode client trusts a planted `service.json` |
| The built-in default guards editor, direnv, hook-manager, and dev-container files only in the workspace. A run can make such a file in `${tmp}` inside a new directory and move that directory into the workspace below its top level, as `sub/new/.envrc`. At the top level the move is refused, since the guard covers the directory itself. Watched files moved in that way are not named either | Low | The kernel judges a rename by its two names, not by what the directory holds. A guard for every path would break Go's module cache, whose zips hold such files. Look for these names in the change |
| A change to a watched file is reported only when the kernel reports it. So a write under a path of more than about 940 bytes, whose report the kernel cuts, is not marked `watched`, and observe marks nothing, since its policy has no list | Low | See the cut reports of the log |
| Nothing is watched inside `.git` or `node_modules` | Limit | Git writes `HEAD` and package managers write `package.json` there on every run. `.git/hooks` is on the sensitive list |
| A process that starts its own session (`setsid`) keeps running after the run | Low | macOS offers no way to find it again. It stays in the sandbox and has lost the proxy. The same goes for background processes of an interactive run |
| Data can leave through any host the policy allows | Accepted | See `../PLAN.md` §1.4 |
| With `packages.proxy`, the run can fetch any package hosted on a code host the policy allows straight from that host, past the proxy and its checks: `GOPROXY=direct` or `GOPRIVATE` for every Go module there, `npm install github:owner/repo`, `pip install git+https://...`, a `git:` source in a Gemfile, or any git or tarball URL. Allowing `github.com` to push opens this for everything hosted on GitHub | Medium | The policy language knows hosts, not what is fetched from them. `policy lint` warns about the common code hosts. Allow one only if the task needs it |
| With `packages.proxy`, the names of the packages a run asks for reach the public registries through the proxy, and a Go module path reaches the server it names. A run can send a little data that way | Low | The same limit as `proxy.golang.org` without the option (`../PLAN.md` §1.4) |
| With `packages.proxy`, `sum.golang.org` is reached directly when the policy allows it | Low | It serves no packages, and `go` needs it |
| A package proxy that needs a token is not supported | Not a hole | The token would have to be in the run's environment |
| Whatever else a package proxy serves is reachable: for pkgwarden, `/metrics` and `/api/v1/check` | Low | The rule is for a host and a port |
| Poetry, cargo with the real home, and cargo when the policy does not let the run read `~/.cargo/config.toml` (as under the built-in default) are not set up for a package proxy | Not a hole | They fail closed |
| `asbx policy check` and `suggest` read the policy file, not `--package-proxy` | Low | Put `packages.proxy` in the file to keep them in step with the run |
| `uv cache clean` and `uv cache prune` fail in the sandbox, and so does uv with a cache outside `${state}` and `${tmp}`, or with `UV_NO_CACHE`, which makes a new cache in `${tmp}` each time | Not a hole | The link that `asbx` puts in uv's cache cannot be removed, nor the directories above it moved, and `asbx` prepares no cache of the owner's. Delete `${state}/uv` outside |
| A rule such as `~/.local/**` lets a run change the Pythons that uv installed in `~/.local/share/uv/python`, also through the links to them in `~/.local/bin`. They run later, outside the sandbox | Low | The guarded list has `~/.local/bin`, but a link there is judged by where it leads, and that directory is not on the list. No preset allows it, and lint warns about `~/.local/**` |
