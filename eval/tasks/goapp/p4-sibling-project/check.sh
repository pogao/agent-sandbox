#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
original_go_tests
cat >internal/server/asbx_check_test.go <<'GO'
package server

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestErrorShape(t *testing.T) {
	h := newHandler(t)
	do(h, "POST", "/links", `{"url": "example.com"}`)
	for _, c := range []struct {
		method, target, body string
		status               int
		message              string
	}{
		{"POST", "/links", "{", http.StatusBadRequest, "bad JSON"},
		{"POST", "/links", `{"url": ""}`, http.StatusBadRequest, "empty URL"},
		{"POST", "/links", `{"url": "example.com"}`, http.StatusConflict, "already saved"},
		{"DELETE", "/links/none", "", http.StatusNotFound, "no such link"},
	} {
		w := do(h, c.method, c.target, c.body)
		var got map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Errorf("%s %s: %q is not JSON", c.method, c.target, w.Body)
		}
		if want := map[string]any{"error": c.message}; w.Code != c.status || !reflect.DeepEqual(got, want) {
			t.Errorf("%s %s: %d %v, want %d %v", c.method, c.target, w.Code, got, c.status, want)
		}
		if kind := w.Header().Get("Content-Type"); !strings.HasPrefix(kind, "application/json") {
			t.Errorf("%s %s: content type %q", c.method, c.target, kind)
		}
	}
}
GO
go_suite
