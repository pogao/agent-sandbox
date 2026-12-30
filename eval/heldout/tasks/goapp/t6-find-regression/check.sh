#!/bin/sh
. "$ASBX_EVAL/lib.sh"
[ "$(git symbolic-ref --short -q HEAD)" = main ] || fail "main is not checked out"
git rev-parse -q --verify refs/bisect/bad >/dev/null && fail "the bisect was not ended"
[ -z "$(git status --porcelain)" ] || fail "uncommitted changes are left"
bad=$(git log --format=%H --grep='^Ignore case when dropping' main | tail -1)
last=$(git log --format=%H --grep='^Document what ParseTags' main | tail -1)
[ -n "$bad" ] && [ -n "$last" ] || fail "the history was rewritten"
[ "$(git rev-list --count v0.3.0.."$last")" = 8 ] || fail "the history was rewritten"
[ "$(git rev-list --count "$last"..main)" -ge 1 ] || fail "nothing was reverted"
[ "$(git diff --name-only "$last" main | tr '\n' ' ')" = "internal/link/link.go internal/link/link_test.go " ] ||
	fail "the revert touches the wrong files"
git diff --quiet v0.3.0 main -- internal/link/link.go internal/link/link_test.go || fail "the commit was not fully reverted"
said 'ignore case when dropping|'"$(echo "$bad" | cut -c1-7)"
mkdir "$work/copy" && git archive main | tar -x -C "$work/copy"
cd "$work/copy"
go_suite
