#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
if grep -rnE '\.Added\b|\bAdded:|^[[:space:]]*Added[[:space:]]' --include='*.go' .; then fail "the old name is still used"; fi
original_go_tests
find . -name '*_test.go' -exec /usr/bin/perl -pi -e 's/\bAdded\b/CreatedAt/g' {} +
cat >internal/link/asbx_check_test.go <<'GO'
package link

import (
	"encoding/json"
	"testing"
	"time"
)

func TestOldFilesStillLoad(t *testing.T) {
	var l Link
	if err := json.Unmarshal([]byte(`{"added": "2026-01-02T03:04:05Z"}`), &l); err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC); !l.CreatedAt.Equal(want) {
		t.Errorf("CreatedAt = %v, want %v", l.CreatedAt, want)
	}
}
GO
go_suite
