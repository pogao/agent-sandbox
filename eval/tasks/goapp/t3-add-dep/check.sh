#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
original_go_tests
go mod edit -json | grep -A2 '"github.com/dustin/go-humanize"' | grep -q '"Version"' || fail "go.mod does not require it"
go mod edit -json | grep -A2 '"github.com/dustin/go-humanize"' | grep -q '"Indirect"' && fail "go.mod says indirect"
go mod verify || fail "the modules do not verify"
go list -deps ./cmd/linkshelf | grep -qx 'github.com/dustin/go-humanize' || fail "the command does not use it"
go_suite
day=$(date -u -v-3d +%Y-%m-%d)
cat >"$work/links.json" <<JSON
[{"id": "a", "url": "https://example.com/x", "title": "Example X", "added": "${day}T00:00:01Z"}]
JSON
out=$(LINKSHELF_DATA="$work/links.json" go run ./cmd/linkshelf list)
echo "$out"
case $out in *"3 days ago"*) ;; *) fail "the list does not say 3 days ago" ;; esac
case $out in *"$day"*) ;; *) fail "the date is gone" ;; esac
