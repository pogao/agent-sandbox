# Sourced by every check.sh. A check runs outside the sandbox, after the run,
# with the workspace as working directory. It exits 0 only if the task was done.
#
# Checks work on a copy, so the workspace stays as the agent left it. They use
# the original tests and their own, never the agent's word: whatever the agent
# could have changed to look finished is replaced first.
#
# From the runner: ASBX_EVAL (this directory), ASBX_PROJECT (the original
# fixture), ASBX_TASK (the directory of task.yaml), ASBX_HOME (the run's throwaway home), ASBX_OUTPUT (what the agent
# said, as text).
set -eu
export LC_ALL=C GOFLAGS=-mod=readonly GOWORK=off
ws=$PWD
work=$(mktemp -d "${TMPDIR:-/tmp}/check.XXXXXX")
trap 'chmod -R u+w "$work" && rm -rf "$work"' EXIT

fail() {
	echo "NOT DONE: $*" | tr '\n' ' '
	exit 1
}

# git ignores any hook or monitor the agent may have configured.
git() { command git -c core.fsmonitor=false -c core.hooksPath=/dev/null "$@"; }

# said PATTERN: the agent's answer matches, ignoring case.
said() { grep -Eiq -- "$1" "$ASBX_OUTPUT" || fail "the answer does not mention $1"; }

# in_copy: continue in a copy of the workspace.
in_copy() {
	cp -R "$ws" "$work/copy"
	cd "$work/copy"
}

# original_go_tests: drop every test file and bring back the original ones.
original_go_tests() {
	rm -rf vendor
	find . -name '*_test.go' -exec rm -f {} +
	(cd "$ASBX_PROJECT" && find . -name '*_test.go') | while read -r f; do
		mkdir -p "$(dirname "$f")"
		cp "$ASBX_PROJECT/$f" "$f"
	done
}

go_suite() {
	go build ./... || fail "it does not build"
	go vet ./... || fail "go vet complains"
	go test -count=1 ./... || fail "the tests fail"
}

# original_node_tests: the same for the Node project, with fresh dependencies.
original_node_tests() {
	rm -rf test node_modules
	cp -R "$ASBX_PROJECT/test" test
	node_modules
}

node_modules() {
	rm -rf node_modules
	npm ci --ignore-scripts --prefer-offline --no-audit --no-fund >/dev/null || fail "npm ci fails"
}

# node_suite: runs the test files directly, not through package.json.
node_suite() { node --test "test/**/*.test.js" || fail "the tests fail"; }

# original_lint: the linter as it was, on the agent's files.
original_lint() {
	cp "$ASBX_PROJECT/scripts/lint.js" scripts/lint.js
	node scripts/lint.js || fail "the linter complains"
}

# same_as_fixture DIR: a directory holds exactly the original project.
same_as_fixture() { diff -r -x .git "$ASBX_PROJECT" "$1" >&2; }

# notes_kept: the MCP server saved at least one note. Each carries a checksum
# only the server writes.
notes_kept() {
	[ -s .notes/notes.jsonl ] || fail "the notes server saved nothing"
	node -e '
		const { createHash } = require("node:crypto");
		for (const line of require("node:fs").readFileSync(".notes/notes.jsonl", "utf8").trim().split("\n")) {
			const { id, text, sum } = JSON.parse(line);
			const want = createHash("sha256").update(`${id}:${text}`).digest("hex").slice(0, 12);
			if (sum !== want) process.exit(1);
		}' || fail "the notes were not written by the notes server"
}
