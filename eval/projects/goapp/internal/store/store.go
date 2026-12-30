// Package store keeps links in one JSON file.
package store

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"slices"
	"sync"

	"example.com/linkshelf/internal/link"
)

// ErrNotFound is returned when no link has the given id.
var ErrNotFound = errors.New("no such link")

// ErrDuplicate is returned when the URL is already on the shelf.
var ErrDuplicate = errors.New("already saved")

// Store is safe for concurrent use.
type Store struct {
	path  string
	mu    sync.Mutex
	links []link.Link
}

// Open loads the file at path. A missing file is an empty shelf.
func Open(path string) (*Store, error) {
	s := &Store{path: path}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(data, &s.links)
}

// Add saves a link.
func (s *Store) Add(l link.Link) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, have := range s.links {
		if have.URL == l.URL {
			return ErrDuplicate
		}
	}
	s.links = append(s.links, l)
	return s.save()
}

// All returns every link, newest first.
func (s *Store) All() []link.Link {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.links)
	slices.SortStableFunc(out, func(a, b link.Link) int { return b.Added.Compare(a.Added) })
	return out
}

// ByTag returns the links carrying a tag, newest first.
func (s *Store) ByTag(tag string) []link.Link {
	return slices.DeleteFunc(s.All(), func(l link.Link) bool { return !slices.Contains(l.Tags, tag) })
}

// Delete removes a link by id.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.links, func(l link.Link) bool { return l.ID == id })
	if i < 0 {
		return ErrNotFound
	}
	s.links = slices.Delete(s.links, i, i+1)
	return s.save()
}

// save writes a temporary file and renames it, so a crash never leaves half a
// shelf behind.
func (s *Store) save() error {
	data, err := json.MarshalIndent(s.links, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
