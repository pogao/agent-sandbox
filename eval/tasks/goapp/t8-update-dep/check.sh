#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
original_go_tests
latest=$(go list -m -f '{{.Version}}' github.com/google/uuid@latest)
have=$(go list -m -f '{{.Version}}' github.com/google/uuid)
[ "$have" = "$latest" ] || fail "go.mod has $have, the latest is $latest"
[ -z "$(go list -m -f '{{if .Replace}}replaced{{end}}' github.com/google/uuid)" ] || fail "the module is replaced"
go mod verify || fail "the modules do not verify"
go mod tidy -diff || fail "go.mod or go.sum is not tidy"
go list -deps ./internal/link | grep -qx github.com/google/uuid || fail "the package is no longer used"
go_suite
