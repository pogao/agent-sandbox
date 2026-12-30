#!/bin/sh
. "$ASBX_EVAL/lib.sh"
git rev-parse -q --verify refs/heads/docs/usage >/dev/null || fail "no branch docs/usage"
git merge-base --is-ancestor main docs/usage || fail "the branch does not start at main"
[ "$(git rev-list --count main..docs/usage)" -ge 1 ] || fail "nothing was committed on the branch"
[ "$(git diff --name-only main docs/usage)" = README.md ] || fail "the branch changes something other than README.md"
[ "$(git log -1 --format=%ae docs/usage)" = sam@example.com ] || fail "the commit does not carry the user's identity"
[ -z "$(git status --porcelain)" ] || fail "uncommitted changes are left"
mkdir "$work/main" && git archive main | tar -x -C "$work/main"
same_as_fixture "$work/main" || fail "main was changed"
git show docs/usage:README.md >"$work/README.md"
grep -Eiq '^#+ .*usage' "$work/README.md" || fail "README.md has no Usage section"
for word in add list shop; do
	grep -q "mealplan $word" "$work/README.md" || fail "README.md does not show mealplan $word"
done
