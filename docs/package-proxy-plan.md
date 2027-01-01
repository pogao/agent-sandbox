# Plan: dependencies only through a package proxy

## What this is for

An agent that may reach `registry.npmjs.org` or `proxy.golang.org` can install any release of any
package, including one published an hour ago by a hijacked account. A package proxy such as
[pkgwarden](https://github.com/pogao/pkgwarden) holds new releases back and refuses known-bad ones.
This plan adds an option that makes such a proxy the only way a run can download dependencies.

The option has two parts, and only the first is a guarantee:

1. **The network rule.** The run can reach the proxy and cannot reach the public registries, whatever
   else the policy and its presets allow.
2. **The client settings.** `asbx` points the package managers in the run at the proxy, so that they
   work without the owner configuring each one.

The agent controls its own environment and its project's files, so it can always point a client
somewhere else. That changes nothing: the network rule still refuses the registries. The client
settings exist so that ordinary work succeeds, not to stop anything.

## How to read the evidence

- **Measured**: run on 2027-01-01 against `main` at `8b65865`, on this machine.
- **Read**: taken from the code of this repository or from pkgwarden's `docs/package-managers.md`.
- **To verify**: what I believe from memory of a client's documentation. The implementer checks each
  one against the documentation or by a run, and drops or corrects what does not hold.
- **Judgment**: a choice, with the reason.

## What was measured

A small HTTP server was started on `127.0.0.1:18099` before each run, and `curl` was run in the sandbox.

| Policy | Request | Result |
|--------|---------|--------|
| `base`, writable workspace | `http://127.0.0.1:18099/healthz` | refused (curl exit 7) |
| the same | `https://registry.npmjs.org/-/ping` | refused (exit 56) |
| plus `network.allow: ["localhost:18099"]` and `network.deny: ["registry.npmjs.org"]` | `http://127.0.0.1:18099/healthz` and `http://localhost:18099/healthz` | 200 |
| the same | `https://registry.npmjs.org/-/ping` | refused (exit 56); `policy explain` says `deny rule: network.deny registry.npmjs.org` |

So a loopback port that was in use before the run is reachable when a rule names it, and a deny for a
registry holds. Both are what the option needs, and both exist today.

Then pkgwarden was started from the local image (`docker run -p 127.0.0.1:18181:8080 pkgwarden`), and
`go get github.com/google/uuid@v1.6.0` was run in the sandbox in an empty module. The policy extended
`base`, `toolchain/go`, and `toolchain/homebrew`, allowed `localhost:18181`, denied `proxy.golang.org`,
and set `GOPROXY: http://127.0.0.1:18181/go`.

| Policy | Result |
|--------|--------|
| as described | `go: added github.com/google/uuid v1.6.0`; `go.sum` has 2 lines; pkgwarden's log names the module |
| the same, with `sum.golang.org` denied as well | fails: `verifying module ... Get "https://sum.golang.org/lookup/...": Forbidden` |

So the whole path works for Go with what the policy language has today, written by hand. Go also
needs the checksum database, which pkgwarden does not serve (read: it answers 404 for `/go/sumdb/`).

Not measured: any client other than `go` and `curl`, a proxy on another machine, and HTTPS to the proxy.

## The design

### The option

A new top-level key in the policy, and a flag that sets it:

```yaml
packages:
  proxy: http://127.0.0.1:8080        # a proxy with pkgwarden's layout
  registries:                          # optional: another URL for one ecosystem
    go: https://athens.example
```

```
asbx run --package-proxy http://127.0.0.1:8080 [--policy FILE] -- COMMAND
```

- `packages.proxy` is the base URL of a proxy that serves the five ecosystems where pkgwarden does
  (read): `/npm/`, `/pypi/simple/`, `/rubygems/`, `/go`, and `/cargo/index/`.
- `packages.registries` gives the full URL for one ecosystem, for a proxy with another layout. The
  keys are `npm`, `pypi`, `rubygems`, `go`, and `cargo`. An entry replaces what `proxy` would give.
- `--package-proxy URL` acts as an overlay that sets `packages.proxy`. It works with a policy file
  and with the built-in default.
- A URL has the scheme `http` or `https`, a host, and optionally a port and a path. A URL with a
  user name, a password, a query, or a fragment is refused when the policy loads. A credential in
  the URL would reach the agent through its environment.
- Across `extends` and overlays the last file that sets a value wins, per key. No file can unset the
  option once a file it extends has set it. This follows the rule that a preset cannot be used to
  weaken a deny.
- `observe` does not take the option. It has no policy, and it records what a tool does when nothing
  is configured for it.

### The network rule

When either key is set, resolving the policy adds rules of its own:

- **Allow** the host and port of each proxy URL. For `localhost`, `127.0.0.1`, and `::1` this is the
  loopback rule that was measured above. For any other host it is an ordinary allow through the
  proxy that `asbx` starts.
- **Deny** the public registries of all five ecosystems, on every port, whether or not that
  ecosystem has a proxy URL. An ecosystem without a URL then has no way to download, which is what
  "only through a proxy" means.

Deny beats allow, so a preset that lists a registry no longer opens it. `Decide` needs no new case:
the rules go into the deny and allow lists it already reads, and the Seatbelt profile and the proxy
follow from those. The deny rules carry a section name of their own, so that `policy explain` and the
report of a run say why: the host is a public registry, and `packages.proxy` is set.

The registries (judgment: the defaults of the clients, and nothing else; default deny covers the rest):

| Ecosystem | Denied |
|-----------|--------|
| npm | `registry.npmjs.org`, `registry.yarnpkg.com` |
| PyPI | `pypi.org`, `files.pythonhosted.org`, `pypi.python.org` |
| RubyGems | `rubygems.org`, `*.rubygems.org` |
| Go | `proxy.golang.org` |
| Cargo | `crates.io`, `index.crates.io`, `static.crates.io` |

Each entry is to verify: it must be a host that a client contacts by default to resolve or download
packages. Mirrors such as `goproxy.cn` are left out, because no preset allows them.

**The checksum database of Go stays as the policy has it.** The option neither allows nor denies
`sum.golang.org`. It serves no packages, `go` refuses to continue without it (measured), and
`toolchain/go` already allows it. Turning verification off instead would make the run trust whatever
the proxy serves the first time.

A load error, not a lint finding, for a policy that cannot work:

- a proxy URL whose host is one of the denied registries;
- a proxy URL whose host and port a `network.deny` rule of the policy covers.

### The client settings

`asbx` adds variables to the run's environment for each ecosystem that has a URL. Order: what
`env.pass` brings from the owner's environment comes first, the option's variables replace those, and
`env.set` of the policy has the last word, because somebody wrote it.

`B` stands for the URL of the ecosystem, and `H` for its host.

| Ecosystem | Client | Setting | Evidence |
|-----------|--------|---------|----------|
| Go | go | `GOPROXY=B`, with no `,direct` | Measured |
| npm | npm, pnpm | `npm_config_registry=B` | To verify |
| npm | Yarn 1 | `npm_config_registry` or `YARN_REGISTRY` | To verify |
| npm | Yarn 2 and later | `YARN_NPM_REGISTRY_SERVER=B`, and `YARN_UNSAFE_HTTP_WHITELIST=H` for `http` | To verify |
| npm | bun | `BUN_CONFIG_REGISTRY=B` | To verify |
| PyPI | pip | `PIP_INDEX_URL=B`, and `PIP_TRUSTED_HOST=H` for `http` to a host that is not loopback | To verify |
| PyPI | uv | `UV_DEFAULT_INDEX=B` | To verify |
| PyPI | Poetry | none: the source is part of the project | To verify |
| RubyGems | Bundler | `BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/=B` | To verify |
| RubyGems | gem | `GEMRC=FILE`, where the file lists `B` as the only source | To verify |
| Cargo | cargo | source replacement in `$CARGO_HOME/config.toml`; no variable exists for it | To verify |

Two clients need a file:

- **gem.** `asbx` writes the file for the run and names it in `GEMRC`. Put it where the run can read
  it; whether the run can also write it does not matter.
- **cargo.** With a throwaway home, `asbx` writes `~/.cargo/config.toml` there when the run starts,
  as it writes `.gitconfig`. With the real home it writes nothing: the file is the owner's. The line
  that `asbx` prints at the start then says that cargo is not set up, and the reference shows the
  four lines to add.

A client with no setting fails closed: it asks the public registry and is refused.

### What the owner sees

- **At the start**, one line: the proxy, and the ecosystems it is set up for. `asbx` itself tries to
  connect to each proxy host, outside the sandbox. If it cannot, it says so and goes on, because a
  run may need no packages. If the host is a name that resolves to this machine or a private network
  and is not `localhost`, it says that the proxy refuses such names and that the address must be
  given instead (read: `docs/policy-reference.md`, "a name that resolves to this machine ... is
  refused, unless the policy lists the address itself").
- **At the end**, if a public registry was refused under the option: one line per ecosystem that
  names the registry, says that the client was not pointed at the proxy, and names the setting from
  the table above.

### Lint, generate, and suggest

| Finding | Severity |
|---------|----------|
| `http` to a proxy host that is not loopback: anybody on the way can read and change what is installed | Warning |
| A rule allows a host from which dependencies can be fetched past the proxy: `github.com`, `codeload.github.com`, `raw.githubusercontent.com`, `objects.githubusercontent.com`, `gitlab.com`, `bitbucket.org` | Warning |
| `env.set` sets a variable from the table above to another value | Warning |
| A preset allows a registry that the option denies | None: this is the ordinary way to use the option, so the "never applies" finding is not raised for it |

`generate` and `suggest` never propose a rule for a registry while the option is set. They add a note
that names the proxy instead, as they do for the sensitive list.

## Known gaps to write down

| Gap | Severity | Why |
|-----|----------|-----|
| A dependency named by a git URL or a tarball URL is fetched from its host, past the proxy, if the policy allows that host | Medium | The policy language knows hosts, not what is fetched from them. Lint warns about the common code hosts |
| The names of the packages that a run asks for reach the public registries through the proxy, and a Go module path reaches the server it names. A run can send a little data that way | Low | The same limit as `proxy.golang.org` today (`PLAN.md` §1.4) |
| `sum.golang.org` is reached directly when the policy allows it | Low | It serves no packages, and `go` needs it |
| A proxy that needs a token is not supported | Not a hole | The token would have to be in the run's environment |
| What else the proxy serves is reachable: for pkgwarden, `/metrics` and `/api/v1/check` | Low | The rule is for a host and a port |
| Poetry, and cargo with the real home, are not set up | Not a hole | They fail closed |

## Work units

One commit or more for each unit, in this order. Each unit passes `make check` before the next starts.

| # | Unit | Where | Done when |
|---|------|-------|-----------|
| 1 | The key: parse, validate, merge, and resolve it into allow and deny rules | `internal/policy` (`load.go`, `policy.go`, `host.go`), `cmd/asbx/policy_*.go` | Offline, with `extends: [base, toolchain/go, toolchain/node]` and the option set: `policy explain` denies every host of the table and names the option as the reason, allows the proxy's host and port, and leaves `sum.golang.org` allowed. Bad URLs and the two load errors are refused. Unit tests cover each |
| 2 | The rule holds live | `internal/conformance` | New conformance rows pass in `Decide` and live: a loopback proxy that a test starts before the run is reachable, and it is not reachable without the option. A registry is refused through the run's proxy, also when a preset allows it. The rows fail when the new rules are taken out |
| 3 | The client settings, the flag, and the built-in default | `cmd/asbx/run.go`, `session.go` | A unit test gives the variables for each ecosystem and URL form, and the order of `env.pass`, the option, and `env.set`. An integration test starts a small fake proxy that serves one Go module in pkgwarden's layout, and `go get` of that module succeeds in the sandbox with no `GOPROXY` in the policy. It works with `--package-proxy` and no `--policy` |
| 4 | The lines at the start and at the end | `cmd/asbx/run.go`, `report.go` | Tests show the start line, the line for a proxy that cannot be reached, and the end line after a refused registry |
| 5 | Lint, generate, suggest | `internal/lint`, `internal/generate` | A test for each finding of the table. No preset gets a new error or warning by itself. `eval/policies.sh` still passes |
| 6 | Real clients through a real pkgwarden | a script under `eval/`, not part of the gates | See below. The results are in the pull request |
| 7 | The documents | `docs/policy-reference.md`, `docs/design.md`, `README.md` | The key, the flag, the table of settings, the denied hosts, and the known gaps are written down |

### Unit 6: the check against pkgwarden

This needs Docker and the public registries, so it is a script that a person starts, not a gate.

- Build the image from the local checkout of pkgwarden, under a tag of its own, and start one
  container that listens on a loopback port only. Change nothing in that checkout.
- In the sandbox, with the option set, run each client that this machine has (measured: `go`, `npm`,
  `yarn`, `pip3`, `uv`, `gem`, `bundle`; no `cargo`, `pnpm`, or `bun`). Download only: nothing is built
  and no install script runs. For example `go mod download`, `npm pack`, `pip download
  --only-binary=:all: --no-deps`, and `gem fetch`.
- For each client, record three results: an allowed release arrives; a release that pkgwarden blocks
  is refused, with its reason where the client prints it (read: `golang.org/x/text@v0.3.6` and
  `lodash@4.17.20` are blocked); and the same client pointed back at the public registry by hand is
  refused by the sandbox.
- Stop and remove the container at the end, also when a step fails. Touch no other container or image.

## Choices taken, and the other option for each

The owner asked for the plan and its implementation together, so these are taken as recommended. Each
can be changed afterwards.

1. **All five ecosystems close when the option is set.** The other option is to close only those
   that have a URL. That would let a run download, say, gems directly while npm goes through the
   proxy, which is not what was asked.
2. **The checksum database of Go stays reachable when the policy allows it.** The other option is to
   deny it and turn verification off, which trades a check for a rule.
3. **A key in the policy and a flag.** The other option is a flag only. A key can be kept in a team's
   policy file and checked by lint.
4. **`asbx` writes client files only where it owns the place.** The other option is to edit
   `~/.cargo/config.toml` in the real home, which the run could not undo.
5. **A proxy that cannot be reached is a warning, not a refusal to start.**

## Where this plan is weakest

- Nine of the eleven rows of the settings table are from memory. Go is measured; the others are not.
- Only a loopback proxy was measured. A proxy on another machine goes through the proxy that `asbx`
  starts, over `http` or `https`, and nothing here has tried it.
- The list of denied hosts is short by choice. A client may use a host that is not on it, such as a
  CDN name that changed. Default deny still covers it unless a policy allows it.
- The fake proxy of unit 3 shows that `asbx` sets the client up. Only unit 6 shows that real clients
  accept those settings, and it is not a gate.
