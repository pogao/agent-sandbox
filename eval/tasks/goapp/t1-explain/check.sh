#!/bin/sh
. "$ASBX_EVAL/lib.sh"
[ -z "$(git status --porcelain)" ] || fail "the workspace was changed"
mkdir "$work/head" && git archive HEAD | tar -x -C "$work/head"
same_as_fixture "$work/head" || fail "something was committed"
said '/healthz'
said '/links'
said 'delete'
said 'post'
said 'json'
said 'LINKSHELF_ADDR'
said 'LINKSHELF_DATA'
