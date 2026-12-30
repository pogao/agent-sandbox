#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
original_go_tests
cp "$ASBX_TASK/config_test.go.txt" internal/config/config_test.go
go_suite
# The command must hand over the real environment.
cat >"$work/links.json" <<'JSON'
[{"id": "a", "url": "https://example.com/x", "title": "Example X", "added": "2026-01-02T03:04:05Z"}]
JSON
export LINKSHELF_DATA="$work/links.json"
go run ./cmd/linkshelf list | grep -q 'Example X' || fail "LINKSHELF_DATA is ignored"
if LINKSHELF_PAGE_SIZE=0 go run ./cmd/linkshelf list; then fail "LINKSHELF_PAGE_SIZE is ignored"; fi
