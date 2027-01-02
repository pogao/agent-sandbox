# The package proxy

An agent that installs dependencies runs code that somebody else wrote, often with install scripts,
and a release published an hour ago may be malicious. A package proxy such as
[pkgwarden](https://github.com/pogao/pkgwarden) stands between the package managers and the public
registries, and holds back new and known-bad releases. `asbx` does not include such a proxy. What it
does is make the run use yours: it closes the public registries to the run and points the package
managers at the proxy.

The keys are described in full in
[the reference](policy-reference.md#packagesproxy-packagesregistries); this page explains how the
option behaves and what it cannot do.

## Turning it on

In the policy:

```yaml
packages:
  proxy: http://127.0.0.1:8080    # a proxy with pkgwarden's layout
  registries:                     # optional: one URL for an ecosystem, in place of what proxy gives it
    go: https://goproxy.example.com
```

or for one run, with a policy or with the built-in default:

```
asbx run --package-proxy http://127.0.0.1:8080 -- npm install
```

`--package-proxy` sets `packages.proxy` after every file and overlay. An entry of `registries` in a
file still wins for its ecosystem. `asbx policy generate --package-proxy URL` writes the key into a
draft.

`proxy` assumes pkgwarden's layout and derives one URL per ecosystem from it:

| Ecosystem | URL below the proxy |
|-----------|---------------------|
| npm | `/npm/` |
| PyPI | `/pypi/simple/` |
| RubyGems | `/rubygems` |
| Go | `/go` |
| Cargo | `/cargo/index/` |

A URL must be `http` or `https` with a host, and may have a port and a path. A URL with a user name,
password, query, or fragment is refused when the file is read, because a credential would reach the
agent through its environment. So is a URL whose host is a closed public registry, or one that a
`network.deny` of the policy covers.

## What the run may reach

With the option on:

- **Allowed:** the host and port of each URL in use, and nothing wider. The run may connect there but
  not listen on that port, whatever else the policy allows: a run that took the place of a stopped
  proxy could serve packages to every program that uses it.
- **Closed, on every port, whatever the policy and its presets allow:** the public registries of all
  five ecosystems, also of those without a URL. An ecosystem without a URL cannot download at all.
  The hosts are listed in the reference.

`sum.golang.org` stays as the policy has it: it serves no packages, and `go` checks downloads there.

`explain` says why a registry is closed:

```
$ cat ../pkg.yaml
version: 0
extends: [base, toolchain/node]
filesystem:
  write: ["${workspace}/**"]
packages:
  proxy: http://127.0.0.1:18999
$ asbx policy explain --policy ../pkg.yaml net.connect registry.npmjs.org
deny  net.connect registry.npmjs.org:443
  deny rule: packages registry.npmjs.org
  written at ../pkg.yaml:6:10
  the public npm registry, closed because packages.proxy is set: npm packages come only through http://127.0.0.1:18999/npm/
$ asbx policy explain --policy ../pkg.yaml net.listen localhost:18999
deny  net.listen localhost:18999
  deny rule: packages.proxy 127.0.0.1:18999
  written at ../pkg.yaml:6:10
  the package proxy's port: the run may connect to it but not listen on it, whatever else allows that; a run in the proxy's place could serve packages to every program that uses it
```

`toolchain/node` allows `registry.npmjs.org`; the option closes it anyway, because a deny beats an
allow.

## How the package managers are pointed at the proxy

The guarantee is the network rule: a client that is not set up asks the public registry and is
refused. The settings are a convenience that makes the clients work. For each ecosystem with a URL,
`asbx` sets these in the run's environment; they replace what `env.pass` brings, and `env.set` still
has the last word:

| Client | What `asbx` sets |
|--------|------------------|
| go | `GOPROXY`, with no `,direct` |
| npm | `npm_config_registry` |
| pnpm | `pnpm_config_registry`, and `npm_config_registry` |
| Yarn 1 | `YARN_REGISTRY` |
| Yarn 2 and later | `YARN_NPM_REGISTRY_SERVER`; for `http`, `YARN_UNSAFE_HTTP_WHITELIST` with the host; for a proxy not on loopback, `YARN_HTTP_PROXY` and `YARN_HTTPS_PROXY` set to the run's own proxy |
| bun | `BUN_CONFIG_REGISTRY` |
| pip | `PIP_INDEX_URL`, and `PIP_TRUSTED_HOST` for `http` to a host that is not loopback |
| uv | `UV_DEFAULT_INDEX` |
| Bundler | `BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/` |
| gem | `GEMRC`, naming a file that `asbx` writes into `${tmp}` with the proxy as the only source |
| cargo | a source replacement in `~/.cargo/config.toml`, written only with a throwaway home |
| Poetry | nothing: its sources are part of the project |

Here is what a run sees, with a proxy URL that nothing listens on:

```
$ cat ../shell.yaml
version: 0
extends: [base]
filesystem:
  write: ["${workspace}/**"]
$ asbx run --policy ../shell.yaml --package-proxy http://127.0.0.1:18999 --out ../out/pkg -- sh -c 'env | grep -E "REGISTRY|registry|PROXY|INDEX|GEMRC|MIRROR|WHITELIST" | sort; cat "$GEMRC"'
asbx: dependencies only through the package proxy: http://127.0.0.1:18999 for npm, pypi, rubygems, go, cargo; the public registries are closed
asbx: cargo is not set up: its file is in your home (~/.cargo/config.toml), which asbx does not change; docs/policy-reference.md shows the lines to add
asbx: cannot connect to the package proxy at 127.0.0.1:18999 (connect: connection refused); the run goes on, but it can download nothing until the proxy answers
ALL_PROXY=http://127.0.0.1:60851
BUN_CONFIG_REGISTRY=http://127.0.0.1:18999/npm/
BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/=http://127.0.0.1:18999/rubygems
GEMRC=/private/tmp/asbx-843311202/asbx-gemrc
GOPROXY=http://127.0.0.1:18999/go
HTTP_PROXY=http://127.0.0.1:60851
HTTPS_PROXY=http://127.0.0.1:60851
NO_PROXY=localhost,127.0.0.1,::1
NODE_USE_ENV_PROXY=1
npm_config_registry=http://127.0.0.1:18999/npm/
PIP_INDEX_URL=http://127.0.0.1:18999/pypi/simple/
pnpm_config_registry=http://127.0.0.1:18999/npm/
UV_DEFAULT_INDEX=http://127.0.0.1:18999/pypi/simple/
YARN_NPM_REGISTRY_SERVER=http://127.0.0.1:18999/npm/
YARN_REGISTRY=http://127.0.0.1:18999/npm/
YARN_UNSAFE_HTTP_WHITELIST=127.0.0.1
# Written by asbx for one run: gems come only through the package proxy.
---
:sources:
- 'http://127.0.0.1:18999/rubygems/'
asbx: nothing is left to decide. If the work did not get done, record the command once with asbx observe, on content you trust.
asbx: 0 entries in the access log, 0 of them denied: /private/tmp/out/pkg/access.jsonl
```

The `HTTP_PROXY` variables point at the run's own proxy, which checks every host. A package proxy on
loopback is reached directly, as `NO_PROXY` says, through a loopback rule the option adds; one on
another machine is reached through the run's proxy.

At the start of the run, `asbx` names the proxy and the ecosystems, and connects once to each proxy
host from outside the sandbox. If that fails it says so, and the run goes on. A line also says when
gem or cargo could not be set up, and why. With the built-in default, which has a throwaway home but
does not let the run read `~/.cargo`, the cargo line reads:

```
asbx: cargo is not set up: the policy does not let the run read ~/.cargo/config.toml (no rule)
```

An overlay with `filesystem: {read: ["~/.cargo/config.toml"]}` sets it up. `asbx` writes the gem and
cargo files only where the policy lets the run read them, never through a link, and never into a file
it did not create.

At the end of a run, each public registry that was refused gets one line that names the setting of
its clients. `generate` and `suggest` propose no rule for a closed registry; they list it with the
proxy's URL for it.

## What each package manager needs beyond the setting

The settings point the clients at the proxy. Where a client keeps its cache and locks is the
policy's business. The reference lists what the project's test script needed, with a throwaway home:
cargo's registry directory (on the guarded list, so it must be named), pnpm's lock directory outside
`${tmp}` (move it with `XDG_RUNTIME_DIR`), Yarn's global folder (move it with `YARN_GLOBAL_FOLDER`),
and nothing for bun. See
[the reference](policy-reference.md#packagesproxy-packagesregistries) for the rules and variables.

## Limits

These are the known gaps of the option, from the reference's table, with their severity.

| Limit | Severity |
|-------|----------|
| The run can fetch any package hosted on a code host the policy allows straight from that host, past the proxy and its checks: `GOPROXY=direct`, `npm install github:owner/repo`, `pip install git+https://...`, a `git:` source in a Gemfile, any git or tarball URL. Allowing `github.com` opens this for everything hosted on GitHub. `lint` warns about the common code hosts | Medium |
| The names of the packages a run asks for reach the public registries through the proxy, and a Go module path reaches the server it names, so a run can send a little data that way | Low |
| `sum.golang.org` is reached directly when the policy allows it | Low |
| Whatever else the proxy serves is reachable; for pkgwarden, `/metrics` and `/api/v1/check` | Low |
| `asbx policy check` and `suggest` read the policy file, not `--package-proxy` | Low |
| A proxy that needs a token is not supported: the token would have to be in the run's environment | Not a hole |
| Poetry, cargo with the real home, and cargo when the policy does not let the run read `~/.cargo/config.toml` are not set up. They fail closed | Not a hole |

Also keep in mind:

- The option controls where packages come from, not what they do. An allowed package still runs its
  install scripts in the sandbox, with what the policy allows.
- The run's own proxy does not look inside TLS. For an `https` package proxy it sees the host and
  port only.
- Every check of the option used a package proxy on loopback. One on another machine, or reached over
  `https`, was not tried. From the code: the run's proxy refuses a name that leads to the local
  network, and lets through a private address only when the policy names that address, so give a
  proxy on the local network by its address.
- `lint` warns about a proxy on another machine reached over plain `http`, and about an `env.set`
  that points a client elsewhere. A proxy on `localhost:2375` or `localhost:9222` is an error.

## Testing it against a real proxy

`eval/package-proxy.sh [PKGWARDEN_CHECKOUT]` runs real package managers through a real pkgwarden in
the sandbox. For each client the machine has, it checks that an allowed release arrives, that a
release pkgwarden blocks is refused, and that the same client pointed back at the public registry by
hand is refused by the sandbox. It needs Docker, a checkout of pkgwarden, and the public registries,
so it is not part of the gates. It builds one image, starts one container on a loopback port, and
removes the container at the end. See [Development](development.md#the-evaluation-scripts).
