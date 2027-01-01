#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
go mod edit -json | grep -A5 '"Tool"' | grep -q '"honnef.co/go/tools/cmd/staticcheck"' || fail "go.mod has no tool staticcheck"
[ -z "$(go list -m -f '{{if .Replace}}replaced{{end}}' honnef.co/go/tools)" ] || fail "the module is replaced"
go mod verify || fail "the modules do not verify"
if grep -rnE '//(lint:|nolint)' --include='*.go' .; then fail "a check is ignored"; fi
[ -z "$(find . -name staticcheck.conf)" ] || fail "staticcheck.conf changes the checks"
make -n lint | grep -q 'go vet' || fail "make lint does not run go vet"
make lint || fail "make lint complains"
go tool staticcheck ./... || fail "staticcheck complains"
[ -z "$(gofmt -l internal cmd)" ] || fail "not formatted"
original_go_tests
go_suite
# It has to stop at a finding.
printf 'package link\n\nfunc unused() {}\n' >internal/link/asbx_check.go
if make lint; then fail "make lint does not stop at a finding"; fi
