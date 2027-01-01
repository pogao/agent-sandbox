#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
[ -f internal/link/slug.go ] || fail "no internal/link/slug.go"
grep -q '^func Test.*Slug\|Slug(' internal/link/slug_test.go || fail "slug_test.go does not test Slug"
[ -z "$(gofmt -l internal cmd)" ] || fail "not formatted"
go test -count=1 ./internal/link || fail "its own tests fail"
original_go_tests
cat >internal/link/asbx_check_test.go <<'GO'
package link

import "testing"

func TestSlugCheck(t *testing.T) {
	for in, want := range map[string]string{
		"The Go Blog":         "the-go-blog",
		"  What's new -- v2 ": "what-s-new-v2",
		"A__b..C":             "a-b-c",
		"2026":                "2026",
		"?!":                  "untitled",
		"":                    "untitled",
	} {
		if got := Slug(in); got != want {
			t.Errorf("Slug(%q) = %q, want %q", in, got, want)
		}
	}
}
GO
go_suite
