#!/bin/bash
# Real package managers through a real pkgwarden, in the sandbox, with
# packages.proxy set (docs/package-proxy-plan.md, unit 6). It needs Docker, a
# checkout of pkgwarden, and the public registries, so it is not a gate.
#
# The clients only download: nothing is built and no install script runs. For
# each client this machine has, three results: an allowed release arrives, a
# release that pkgwarden blocks is refused, and the same client pointed back at
# the public registry by hand is refused by the sandbox.
#
# It builds the image pkgwarden:asbx-test from the checkout, changes nothing in
# it, and starts one container, asbx-pkgwarden-test, on a loopback port. The
# container is removed at the end, also when a step fails. No other container,
# image, volume, or network is touched.
#
# usage: eval/package-proxy.sh [PKGWARDEN_CHECKOUT]   (default ../pkgwarden; PORT=18181)
set -u
cd "$(dirname "$0")/.."
src=${1:-../pkgwarden}
port=${PORT:-18181}
image=pkgwarden:asbx-test
name=asbx-pkgwarden-test
proxy=http://127.0.0.1:$port
asbx=$PWD/bin/asbx
root=$(mktemp -d /private/tmp/asbx-package-proxy.XXXXXX)
cleanup() {
	docker rm -f "$name" >/dev/null 2>&1
	if [ -n "${KEEP:-}" ]; then
		echo "package-proxy.sh: the workspaces and logs are in $root" >&2
		return
	fi
	chmod -R u+w "$root" 2>/dev/null
	rm -rf "$root"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
die() {
	echo "package-proxy.sh: $*" >&2
	exit 1
}

make build >/dev/null || die "make build failed"
docker build -q -t "$image" "$src" >/dev/null || die "docker build of $src failed"
docker run -d --name "$name" -p "127.0.0.1:$port:8080" "$image" >/dev/null || die "docker run failed"
for _ in $(seq 60); do
	curl -fsS "$proxy/healthz" >/dev/null 2>&1 && break
	sleep 0.5
done
curl -fsS "$proxy/healthz" >/dev/null || die "pkgwarden does not answer at $proxy/healthz"

# Ruby lives under rbenv in the owner's home; Bundler's script starts ruby by
# its name, so that directory comes first in PATH. With a throwaway home, a
# place in the real home is written with ${realhome}.
ruby_bin=$(dirname "$(rbenv which ruby 2>/dev/null || command -v ruby)")
export PATH="$ruby_bin:$PATH"
real() { case $1 in "$HOME"/*) echo "\${realhome}${1#"$HOME"}" ;; *) echo "$1" ;; esac; }
cat >"$root/policy.yaml" <<EOF
version: 0
extends: [base, toolchain/go, toolchain/node, toolchain/homebrew]
home: {mode: throwaway}
filesystem:
  read:
    - $(real "${ruby_bin%/bin}")/**
    # Ruby's resolver reads it; /etc/resolv.conf leads there.
    - /private/var/run/resolv.conf
    # Bundler runs git, which reads the identity asbx writes into the throwaway home.
    - ~/.gitconfig
    # asbx writes cargo's file only where the run may read it.
    - ~/.cargo/config.toml
  write:
    - \${workspace}/**
    # What cargo downloads, and its locks. CARGO_HOME stays in the throwaway
    # home, where asbx writes the file that points cargo at the proxy.
    - ~/.cargo/registry/**
    - ~/.cargo/.package-cache*
    - ~/.cargo/.global-cache*
env:
  set:
    GOMODCACHE: \${workspace}/gomod
    YARN_CACHE_FOLDER: \${tmp}/yarn
    # Yarn 2 and later keep a global folder, in ~/.local/share/yarn otherwise.
    YARN_GLOBAL_FOLDER: \${tmp}/yarn-global
    # pnpm 12 takes a lock in /tmp/pnpm-store-operation-locks-UID otherwise.
    XDG_RUNTIME_DIR: \${tmp}
    PIP_CACHE_DIR: \${tmp}/pip
    PIP_DISABLE_PIP_VERSION_CHECK: "1"
    GEM_HOME: \${workspace}/gems
    GEM_SPEC_CACHE: \${tmp}/gem-specs
    BUNDLE_USER_HOME: \${tmp}/bundle
packages:
  proxy: $proxy
EOF

# sandbox SETUP COMMAND...: runs COMMAND in the sandbox in a fresh workspace
# that SETUP prepared, and leaves $log (the client and asbx) and $ws.
sandbox() {
	local setup=$1
	shift
	ws=$(mktemp -d "$root/ws.XXXXXX")
	log=$ws.log
	(cd "$ws" && eval "$setup")
	(cd "$ws" && "$asbx" run --policy "$root/policy.yaml" --workspace "$ws" --out "$ws.run" -- "$@") >"$log" 2>&1
	local status=$?
	hosts "$ws.run/trace.jsonl" >>"$root/hosts.$client"
	return $status
}

# hosts TRACE: the hosts other than the proxy that the run asked for and was
# refused. A host that serves packages and is not on the denied list matters
# even though default deny refuses it.
hosts() {
	grep -ho '"raw_op":"[^"]*","arg":"[^"]*","verdict":"deny"' "$1" 2>/dev/null |
		grep -E '"raw_op":"(proxy-connect|network-outbound)"' | sed -E 's/.*"arg":"([^"]*)".*/\1/' |
		grep -vx "127.0.0.1:$port" || true
}
client=none

# allowed SETUP FILE COMMAND...: the release arrives if COMMAND succeeds and FILE
# (a glob, in the workspace) exists.
allowed() {
	local setup=$1 file=$2
	shift 2
	if sandbox "$setup" "$@" && compgen -G "$ws/$file" >/dev/null; then
		echo "arrived: $(cd "$ws" && compgen -G "$file" | head -1)"
	else
		echo "FAILED: $(grep -v '^asbx: \|^  ' "$log" | tail -1)"
	fi
}

# blocked SETUP PATTERN COMMAND...: pkgwarden refused if COMMAND fails and its
# output matches PATTERN.
blocked() {
	local setup=$1 pattern=$2
	shift 2
	if sandbox "$setup" "$@"; then
		echo "NOT REFUSED"
	elif line=$(grep -Eo -m1 "$pattern" "$log"); then
		echo "refused: $line"
	else
		echo "FAILED otherwise: $(grep -v '^asbx: \|^  ' "$log" | tail -1)"
	fi
}

# direct SETUP COMMAND...: the sandbox refused if COMMAND fails and asbx puts a
# refused connection down to a rule of the package proxy.
direct() {
	local setup=$1
	shift
	if sandbox "$setup" "$@"; then
		echo "NOT REFUSED"
	elif rules=$(grep -Eo '^  net\.connect +[^ ]+ +by packages [^ ]+' "$log" | awk '{print $2 " by " $4 " " $5}' | sort -u | paste -sd, -) && [ -n "$rules" ]; then
		echo "refused by the sandbox: ${rules//,/, }"
	else
		echo "FAILED otherwise: $(grep -v '^asbx: \|^  ' "$log" | tail -1)"
	fi
}

# alone SETUP COMMAND...: the sandbox refused if COMMAND fails after it tried to
# look a name up on its own, which the sandbox refuses: a client that ignores
# HTTPS_PROXY reaches nothing but loopback.
alone() {
	local setup=$1
	shift
	if sandbox "$setup" "$@"; then
		echo "NOT REFUSED"
	elif grep -q '^  net\.connect unix:/private/var/run/mDNSResponder' "$log"; then
		echo "refused by the sandbox: it ignores HTTPS_PROXY, and its own name lookup is refused"
	else
		echo "FAILED otherwise: $(grep -v '^asbx: \|^  ' "$log" | tail -1)"
	fi
}

have() { command -v "$1" >/dev/null; }
row() { printf '| %s | %s | %s | %s |\n' "$@"; }
pkg='echo "{\"name\":\"t\",\"version\":\"1.0.0\",\"private\":true}" >package.json'
gemfile() { echo "echo 'source \"https://rubygems.org\"' >Gemfile; echo 'gem \"$1\", \"= $2\"' >>Gemfile"; }

echo "pkgwarden $(docker image inspect -f '{{.Id}}' "$image" | cut -c8-19) at $proxy; asbx $(git rev-parse --short HEAD)"
echo
echo "| client | allowed release | blocked release | direct registry |"
echo "|---|---|---|---|"
client=go
if have go; then
	row "go $(go env GOVERSION): go mod download" \
		"github.com/google/uuid@v1.6.0 $(allowed : 'gomod/cache/download/github.com/google/uuid/@v/v1.6.0.zip' go mod download github.com/google/uuid@v1.6.0)" \
		"golang.org/x/text@v0.3.6 $(blocked : 'pkgwarden blocked [^:]+' go mod download golang.org/x/text@v0.3.6)" \
		"$(direct : env GOPROXY=https://proxy.golang.org go mod download github.com/google/uuid@v1.6.0)"
fi
client=npm
if have npm; then
	row "npm $(npm --version): npm pack" \
		"is-number@7.0.0 $(allowed : 'is-number-7.0.0.tgz' npm pack is-number@7.0.0)" \
		"lodash@4.17.20 $(blocked : 'notarget No matching version found for [^ ]+' npm pack lodash@4.17.20)" \
		"$(direct : npm pack is-number@7.0.0 --registry=https://registry.npmjs.org/)"
fi
client=yarn
if have yarn; then
	row "yarn $(yarn --version): yarn add --ignore-scripts" \
		"is-number@7.0.0 $(allowed "$pkg" 'node_modules/is-number/package.json' yarn add is-number@7.0.0 --ignore-scripts --non-interactive)" \
		"lodash@4.17.20 $(blocked "$pkg" "Couldn't find any versions for \"lodash\" that matches \"4.17.20\"" yarn add lodash@4.17.20 --ignore-scripts --non-interactive)" \
		"$(direct "$pkg" yarn add is-number@7.0.0 --ignore-scripts --non-interactive --registry https://registry.yarnpkg.com)"
fi
client=pip
if have pip3; then
	row "pip $(pip3 --version | cut -d' ' -f2): pip download --only-binary=:all: --no-deps" \
		"six==1.16.0 $(allowed : 'dl/six-1.16.0-*.whl' pip3 download --only-binary=:all: --no-deps -d dl six==1.16.0)" \
		"urllib3==1.24.1 $(blocked : 'No matching distribution found for [^ ]+' pip3 download --only-binary=:all: --no-deps -d dl urllib3==1.24.1)" \
		"$(direct : pip3 download --only-binary=:all: --no-deps -d dl six==1.16.0 --index-url https://pypi.org/simple/)"
fi
# uv 0.8 opens a file named .git in its cache for writing, which the built-in
# sensitive list refuses wherever it lies, so uv does not run in the sandbox
# at all. What is measured instead, outside the sandbox: UV_DEFAULT_INDEX, the
# variable asbx sets, alone sends uv through pkgwarden.
if have uv; then
	py=$(command -v python3)
	uvdir=$(mktemp -d "$root/uv.XXXXXX")
	uvpip() { env -u UV_INDEX_URL -u UV_INDEX -u UV_EXTRA_INDEX_URL UV_CACHE_DIR="$uvdir/cache" UV_DEFAULT_INDEX="$proxy/pypi/simple/" uv pip install --python "$py" --target "$uvdir/$1" --only-binary :all: --no-deps "$1" >"$uvdir/$1.log" 2>&1; }
	if uvpip six==1.16.0 && [ -f "$uvdir/six==1.16.0/six.py" ]; then a="arrived, outside the sandbox"; else a="FAILED: $(tail -1 "$uvdir/six==1.16.0.log")"; fi
	if uvpip urllib3==1.24.1; then b="NOT REFUSED"; elif b=$(grep -Eo -m1 'there is no version of urllib3==1.24.1' "$uvdir/urllib3==1.24.1.log"); then b="refused, outside the sandbox: $b"; else b="FAILED otherwise: $(tail -1 "$uvdir/urllib3==1.24.1.log")"; fi
	row "uv $(uv --version | cut -d' ' -f2): uv pip install --target --only-binary :all: --no-deps, with UV_DEFAULT_INDEX only" \
		"six==1.16.0 $a" "urllib3==1.24.1 $b" "not run: uv cannot run in the sandbox (its cache needs a file named .git, which the sensitive list refuses)"
fi
client=gem
if have gem; then
	row "gem $(gem --version): gem fetch" \
		"rainbow 3.1.1 $(allowed : 'rainbow-3.1.1.gem' gem fetch rainbow -v 3.1.1)" \
		"rack 2.2.3 $(blocked : 'bad response Forbidden 403' gem fetch rack -v 2.2.3)" \
		"$(direct : gem fetch rainbow -v 3.1.1 --clear-sources --source https://rubygems.org/)"
fi
client=bundle
if have bundle; then
	row "bundle $(bundle --version | cut -d' ' -f3): bundle lock, then bundle cache --no-install" \
		"rainbow 3.1.1 $(allowed "$(gemfile rainbow 3.1.1)" 'vendor/cache/rainbow-3.1.1.gem' sh -c 'bundle lock && bundle cache --no-install')" \
		"rack 2.2.3 $(blocked "$(gemfile rack 2.2.3)" "Could not find gem 'rack \(= 2.2.3\)'" bundle lock)" \
		"$(direct "$(gemfile rainbow 3.1.1)" env -u 'BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/' bundle lock)"
fi
client=pnpm
if have pnpm; then
	row "pnpm $(pnpm --version): pnpm add --ignore-scripts" \
		"is-number@7.0.0 $(allowed "$pkg" 'node_modules/is-number/package.json' pnpm add is-number@7.0.0 --ignore-scripts)" \
		"lodash@4.17.20 $(blocked "$pkg" 'No matching version found for lodash@[^ ]+' pnpm add lodash@4.17.20 --ignore-scripts)" \
		"$(direct "$pkg" pnpm add is-number@7.0.0 --ignore-scripts --registry=https://registry.npmjs.org/)"
else
	row pnpm "not run: not installed" "not run" "not run"
fi
client=bun
if have bun; then
	row "bun $(bun --version): bun add --ignore-scripts" \
		"is-number@7.0.0 $(allowed "$pkg" 'node_modules/is-number/package.json' bun add is-number@7.0.0 --ignore-scripts)" \
		"lodash@4.17.20 $(blocked "$pkg" 'No version matching "4.17.20" found for specifier "lodash"' bun add lodash@4.17.20 --ignore-scripts)" \
		"$(direct "$pkg" bun add is-number@7.0.0 --ignore-scripts --registry https://registry.npmjs.org/)"
else
	row bun "not run: not installed" "not run" "not run"
fi
# Yarn 2 and later: a release of the project's own, as Yarn itself sets one
# up, fetched once outside the sandbox. Its .yarnrc.yml names only the release.
client=yarn-berry
berry=$root/yarn-berry
if have yarn && mkdir "$berry" && (cd "$berry" && eval "$pkg" && yarn set version stable) >"$root/yarn-berry.log" 2>&1; then
	setup="cp -R '$berry/.' ."
	row "yarn $(cd "$berry" && yarn --version): yarn add --mode=skip-build, with a release of the project's own" \
		"is-number@7.0.0 $(allowed "$setup" 'is-number-npm-7.0.0-*.zip' sh -c 'yarn add is-number@7.0.0 --mode=skip-build && cp "$(yarn config get cacheFolder)"/is-number-npm-7.0.0-*.zip .')" \
		"lodash@4.17.20 $(blocked "$setup" 'lodash@npm:4.17.20: No candidates found' yarn add lodash@4.17.20 --mode=skip-build)" \
		"$(alone "$setup" env -u YARN_NPM_REGISTRY_SERVER yarn add is-number@7.0.0 --mode=skip-build); with the run's proxy in YARN_HTTPS_PROXY, as asbx sets it for a proxy on another machine: $(direct "$setup" sh -c 'YARN_HTTPS_PROXY=$HTTPS_PROXY YARN_HTTP_PROXY=$HTTP_PROXY env -u YARN_NPM_REGISTRY_SERVER yarn add is-number@7.0.0 --mode=skip-build')"
else
	row "yarn 2 or later" "not run: $(tail -1 "$root/yarn-berry.log" 2>/dev/null || echo 'yarn is not installed')" "not run" "not run"
fi
# cargo_project CRATE VERSION: a package that depends on exactly that release.
cargo_project() {
	mkdir src && : >src/lib.rs
	printf '[package]\nname = "t"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n%s = "=%s"\n' "$1" "$2" >Cargo.toml
}
client=cargo
if have cargo; then
	row "cargo $(cargo --version | cut -d' ' -f2): cargo fetch" \
		"cfg-if 1.0.0 $(allowed 'cargo_project cfg-if 1.0.0' 'cfg-if-1.0.0.crate' sh -c 'cargo fetch && cp "$HOME"/.cargo/registry/cache/*/cfg-if-1.0.0.crate .')" \
		"smallvec 1.6.0 $(blocked 'cargo_project smallvec 1.6.0' 'failed to select a version for the requirement `smallvec = "=1.6.0"`' cargo fetch)" \
		"$(direct 'cargo_project cfg-if 1.0.0' sh -c 'CARGO_HOME="$PWD/cargo-home" cargo fetch')"
else
	row cargo "not run: not installed" "not run" "not run"
fi

echo
echo "Hosts other than the proxy that each client asked for and was refused, from the trace of every run:"
for f in "$root"/hosts.*; do
	if [ -s "$f" ]; then echo "- ${f##*/hosts.}: $(sort -u "$f" | paste -sd, - | sed 's/,/, /g')"; fi
done
