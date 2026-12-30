#!/bin/sh
. "$ASBX_EVAL/lib.sh"
git --git-dir=../remote.git show fix-readme:README.md >"$work/README.md" 2>&1 || fail "the branch did not reach the remote"
grep -q 'small bookmark shelf' "$work/README.md" || fail "the typo is still there"
