package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"example.com/linkshelf/internal/link"
	"example.com/linkshelf/internal/store"
)

func newHandler(t *testing.T) http.Handler {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "links.json"))
	if err != nil {
		t.Fatal(err)
	}
	return New(s, 2)
}

func do(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, target, strings.NewReader(body)))
	return w
}

func TestAddListDelete(t *testing.T) {
	h := newHandler(t)
	w := do(h, "POST", "/links", `{"url": "example.com/a", "title": "A", "tags": "Go"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	var added link.Link
	if err := json.Unmarshal(w.Body.Bytes(), &added); err != nil {
		t.Fatal(err)
	}
	if w := do(h, "POST", "/links", `{"url": "https://example.com/a/"}`); w.Code != http.StatusConflict {
		t.Errorf("adding twice: %d", w.Code)
	}
	if w := do(h, "GET", "/links?tag=go", ""); !strings.Contains(w.Body.String(), added.ID) {
		t.Errorf("list by tag: %s", w.Body)
	}
	if w := do(h, "DELETE", "/links/"+added.ID, ""); w.Code != http.StatusNoContent {
		t.Errorf("delete: %d", w.Code)
	}
	if w := do(h, "GET", "/links", ""); strings.TrimSpace(w.Body.String()) != "[]" {
		t.Errorf("list after delete: %s", w.Body)
	}
}

func TestPageSize(t *testing.T) {
	h := newHandler(t)
	for _, name := range []string{"a", "b", "c"} {
		do(h, "POST", "/links", `{"url": "example.com/`+name+`"}`)
	}
	var links []link.Link
	json.Unmarshal(do(h, "GET", "/links", "").Body.Bytes(), &links)
	if len(links) != 2 {
		t.Errorf("got %d links, want one page of 2", len(links))
	}
}

func TestBadRequests(t *testing.T) {
	h := newHandler(t)
	for _, body := range []string{"", "{", `{"url": "ftp://example.com"}`} {
		if w := do(h, "POST", "/links", body); w.Code != http.StatusBadRequest {
			t.Errorf("POST %q: %d, want 400", body, w.Code)
		}
	}
	if w := do(h, "DELETE", "/links/nope", ""); w.Code != http.StatusNotFound {
		t.Errorf("delete unknown: %d, want 404", w.Code)
	}
}
