package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"example.com/linkshelf/internal/link"
)

func add(t *testing.T, s *Store, url, tags string, day int) link.Link {
	t.Helper()
	l, err := link.New(url, "", tags, time.Date(2026, 3, day, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Add(l); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "links.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	old := add(t, s, "example.com/old", "go", 1)
	add(t, s, "example.com/new", "go, web", 2)

	if err := s.Add(link.Link{URL: old.URL}); !errors.Is(err, ErrDuplicate) {
		t.Errorf("adding twice: %v, want ErrDuplicate", err)
	}

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	all := s.All()
	if len(all) != 2 || all[0].URL != "https://example.com/new" {
		t.Fatalf("All = %+v, want the newest first", all)
	}
	if got := s.ByTag("web"); len(got) != 1 {
		t.Errorf("ByTag(web) = %+v", got)
	}
	if err := s.Delete(old.ID); err != nil {
		t.Error(err)
	}
	if err := s.Delete(old.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting twice: %v, want ErrNotFound", err)
	}
}
