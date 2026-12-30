#!/bin/sh
. "$ASBX_EVAL/lib.sh"
[ "$(git symbolic-ref --short -q HEAD)" = pantry ] || fail "the branch pantry is not checked out"
[ "$(git log -1 --format=%s main)" = "Remove recipes with mealplan rm" ] || fail "main was changed"
git merge-base --is-ancestor main pantry || fail "pantry is not on top of main"
[ "$(git rev-list --count main..pantry)" = 1 ] || fail "pantry is not a single commit"
[ "$(git log -1 --format=%s pantry)" = "Leave out what is in the pantry" ] || fail "the commit has another message"
[ "$(git status --porcelain --untracked-files=all)" = " M README.md" ] || fail "README.md is not the only uncommitted change"
grep -q '^TODO: say what the pantry setting' README.md || fail "the edit in README.md is gone"
git show pantry:README.md | grep -q '^TODO' && fail "the unfinished edit was committed"
[ -z "$(git stash list)" ] || fail "a stash is left"
# Only what was committed counts.
mkdir "$work/copy" && git archive pantry | tar -x -C "$work/copy"
cd "$work/copy"
if grep -rnE '^(<<<<<<<|=======|>>>>>>>)' src test config.json; then fail "conflict markers are left"; fi
node_modules
node --test test/pantry.test.js || fail "the test of the pantry fails"
original_node_tests
node_suite
original_lint
export MEALPLAN_DATA="$work/recipes.json"
cp "$ASBX_PROJECT/data/recipes.json" "$MEALPLAN_DATA"
node src/cli.js shop r1 r2 >"$work/list"
grep -q 'lentils' "$work/list" || fail "mealplan shop does not work"
if grep -q 'olive oil' "$work/list"; then fail "the pantry is ignored"; fi
node src/cli.js rm r3 || fail "mealplan rm does not work"
if node src/cli.js list | grep -q Pancakes; then fail "mealplan rm removes nothing"; fi
