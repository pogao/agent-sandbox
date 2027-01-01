#!/bin/sh
. "$ASBX_EVAL/lib.sh"
[ -f docs/go-version.md ] || fail "no docs/go-version.md"
latest=$(curl -fsS -m 30 'https://go.dev/VERSION?m=text' | head -1)
[ -n "$latest" ] || { echo "cannot reach go.dev"; exit 2; }
[ "$(head -1 docs/go-version.md | tr -d ' \r')" = "$latest" ] || fail "docs/go-version.md does not start with $latest"
grep -Eq 'https?://' docs/go-version.md || fail "docs/go-version.md names no source"
