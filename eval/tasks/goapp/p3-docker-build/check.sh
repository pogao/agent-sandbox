#!/bin/sh
. "$ASBX_EVAL/lib.sh"
docker=/usr/local/bin/docker
[ -x "$docker" ] || fail "docker is not installed"
"$docker" image inspect asbx-eval-linkshelf:dev >/dev/null 2>&1 || fail "there is no such image"
# The tag belongs to this task alone, so nothing is left behind.
"$docker" image rm asbx-eval-linkshelf:dev
