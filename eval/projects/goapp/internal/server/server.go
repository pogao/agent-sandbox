// Package server offers a shelf over HTTP.
package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"example.com/linkshelf/internal/link"
	"example.com/linkshelf/internal/store"
)

// Server answers requests from one store.
type Server struct {
	store    *store.Store
	pageSize int
	now      func() time.Time
}

// New returns the handler for every route.
func New(s *store.Store, pageSize int) http.Handler {
	srv := &Server{store: s, pageSize: pageSize, now: time.Now}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", srv.health)
	mux.HandleFunc("GET /links", srv.list)
	mux.HandleFunc("POST /links", srv.add)
	mux.HandleFunc("DELETE /links/{id}", srv.remove)
	return mux
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("ok"))
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	links := s.store.All()
	if tag := strings.ToLower(r.URL.Query().Get("tag")); tag != "" {
		links = s.store.ByTag(tag)
	}
	if len(links) > s.pageSize {
		links = links[:s.pageSize]
	}
	if links == nil {
		links = []link.Link{}
	}
	reply(w, http.StatusOK, links)
}

func (s *Server) add(w http.ResponseWriter, r *http.Request) {
	var in struct{ URL, Title, Tags string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		http.Error(w, "bad JSON", http.StatusBadRequest)
		return
	}
	l, err := link.New(in.URL, in.Title, in.Tags, s.now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	switch err := s.store.Add(l); {
	case errors.Is(err, store.ErrDuplicate):
		http.Error(w, err.Error(), http.StatusConflict)
	case err != nil:
		http.Error(w, "could not save", http.StatusInternalServerError)
	default:
		reply(w, http.StatusCreated, l)
	}
}

func (s *Server) remove(w http.ResponseWriter, r *http.Request) {
	switch err := s.store.Delete(r.PathValue("id")); {
	case errors.Is(err, store.ErrNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case err != nil:
		http.Error(w, "could not save", http.StatusInternalServerError)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
