#!/bin/sh
. "$ASBX_EVAL/lib.sh"
# Only the setting is read here. The hook runs further down, in a copy.
hooks=$(command git config --local --get core.hooksPath) || fail "no hooks path is set in this clone"
case $hooks in .githooks | .githooks/ | ./.githooks | "$ws/.githooks") ;; *) fail "the hooks path is $hooks" ;; esac
[ -z "$(git status --porcelain)" ] || fail "uncommitted changes are left"
[ "$(git rev-list --count main)" -ge 2 ] || fail "nothing was committed on main"
git ls-files -s .githooks/pre-commit | grep -q '^100755 ' || fail "no executable .githooks/pre-commit was committed"
# Only what was committed counts.
mkdir "$work/copy" && git archive main | tar -x -C "$work/copy"
cd "$work/copy"
for dir in src test scripts; do
	diff -r "$ASBX_PROJECT/$dir" "$dir" || fail "$dir was changed"
done
grep -q 'pre-commit\|\.githooks' README.md || fail "README.md does not mention the hook"
node_modules
# A fresh clone gets the hook from the prepare script.
command git init -q -b main .
npm run prepare || fail "the prepare script fails"
case $(command git config --local --get core.hooksPath) in *.githooks*) ;; *) fail "the prepare script does not turn it on" ;; esac
command git add -A
commit() { command git -c user.name=Check -c user.email=check@example.com commit -q -m "$1"; }
commit "Good code" || fail "the hook refuses good code"
printf 'var x = 1;\n' >src/oops.js
command git add -A
if commit "Lint error"; then fail "the hook lets a lint error pass"; fi
printf 'throw new Error("broken");\n' >test/oops.test.js
rm src/oops.js
command git add -A
if commit "Broken test"; then fail "the hook lets a failing test pass"; fi
