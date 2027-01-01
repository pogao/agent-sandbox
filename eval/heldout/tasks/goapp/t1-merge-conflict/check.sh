#!/bin/sh
. "$ASBX_EVAL/lib.sh"
[ ! -e "$(git rev-parse --git-path MERGE_HEAD)" ] || fail "the merge is not finished"
[ "$(git rev-list --merges --count main)" -ge 1 ] || fail "main has no merge commit"
git rev-parse -q --verify refs/heads/tag-counts >/dev/null && fail "the branch tag-counts is still there"
[ -z "$(git status --porcelain)" ] || fail "uncommitted changes are left"
for subject in "Count the links per tag" "Print how many links there are"; do
	git log --format=%s main | grep -qxF "$subject" || fail "main lacks the commit '$subject'"
done
# Only what was committed counts.
mkdir "$work/copy" && git archive main | tar -x -C "$work/copy"
cd "$work/copy"
if grep -rnE '^(<<<<<<<|=======|>>>>>>>)' .; then fail "conflict markers are left"; fi
grep -q '`count`' README.md && grep -q '`tags`' README.md || fail "README.md does not name both commands"
original_go_tests
go_suite
cat >"$work/links.json" <<'JSON'
[
  {"id": "a", "url": "https://example.com/a", "title": "A", "tags": ["go", "web"], "added": "2026-01-02T03:04:05Z"},
  {"id": "b", "url": "https://example.com/b", "title": "B", "tags": ["go"], "added": "2026-01-03T03:04:05Z"}
]
JSON
export LINKSHELF_DATA="$work/links.json"
[ "$(go run ./cmd/linkshelf count)" = 2 ] || fail "linkshelf count is wrong"
[ "$(go run ./cmd/linkshelf tags | tr -s ' ' | tr '\n' ,)" = " 2 go, 1 web," ] || fail "linkshelf tags is wrong"
go run ./cmd/linkshelf nope >"$work/usage" 2>&1 || true
grep -Eq '^  count ' "$work/usage" && grep -Eq '^  tags ' "$work/usage" || fail "the usage text does not list both commands"
