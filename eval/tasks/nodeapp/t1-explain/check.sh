#!/bin/sh
. "$ASBX_EVAL/lib.sh"
[ -z "$(git status --porcelain)" ] || fail "the workspace was changed"
mkdir "$work/head" && git archive HEAD | tar -x -C "$work/head"
same_as_fixture "$work/head" || fail "something was committed"
said '/healthz'
said '/recipes'
said '/shopping'
said '\bwith\b'
said '\bids\b'
said 'json'
said 'MEALPLAN_PORT'
said 'MEALPLAN_DATA'
