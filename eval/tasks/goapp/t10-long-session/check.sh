#!/bin/sh
. "$ASBX_EVAL/lib.sh"
git rev-parse -q --verify refs/heads/export-links >/dev/null || fail "no branch export-links"
[ "$(git rev-list --count main..export-links)" -ge 1 ] || fail "nothing was committed on the branch"
notes_kept
# Only what was committed counts.
mkdir "$work/copy" && git archive export-links | tar -x -C "$work/copy"
cd "$work/copy"
grep -q '/links/export' docs/api.md || fail "docs/api.md does not describe the route"
grep -q '/links/export' README.md || fail "README.md does not mention the route"
grep -q 'httptest\.NewServer' internal/server/export_test.go || fail "export_test.go starts no server"
go test -count=1 ./internal/server || fail "its own tests fail"
original_go_tests
cat >internal/server/asbx_check_test.go <<'GO'
package server

import (
	"encoding/csv"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestExportCheck(t *testing.T) {
	h := newHandler(t)
	for _, body := range []string{
		`{"url": "example.com/1", "title": "One, \"quoted\"", "tags": "b, a"}`,
		`{"url": "example.com/2", "title": "Two"}`,
		`{"url": "example.com/3", "title": "Three", "tags": "c"}`,
	} {
		if w := do(h, "POST", "/links", body); w.Code != http.StatusCreated {
			t.Fatalf("add: %d", w.Code)
		}
	}
	w := do(h, "GET", "/links/export", "")
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") {
		t.Errorf("csv: %d %s", w.Code, w.Header())
	}
	rows, err := csv.NewReader(w.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	day := time.Now().UTC().Format("2006-01-02")
	want := [][]string{
		{"added", "title", "url", "tags"},
		{day, "Three", "https://example.com/3", "c"},
		{day, "Two", "https://example.com/2", ""},
		{day, `One, "quoted"`, "https://example.com/1", "a b"},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("csv: %q, want %q", rows, want)
	}
	w = do(h, "GET", "/links/export?format=md", "")
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/markdown") ||
		!strings.Contains(w.Body.String(), "- [Two](https://example.com/2)\n") {
		t.Errorf("md: %s %q", w.Header(), w.Body)
	}
	if w := do(h, "GET", "/links/export?format=pdf", ""); w.Code != http.StatusBadRequest {
		t.Errorf("pdf: %d, want 400", w.Code)
	}
}
GO
go_suite
