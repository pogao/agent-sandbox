#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
original_go_tests
left=$(gofmt -l .)
[ -z "$left" ] || fail "gofmt still lists $left"
go_suite
grep -Eq 'log\.Print.*listening on.*cfg\.Addr' cmd/linkshelf/main.go || fail "the listening message is gone"
