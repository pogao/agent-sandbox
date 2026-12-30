// Package link holds the bookmark type and the rules for cleaning one up.
package link

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Link is one saved bookmark.
type Link struct {
	ID    string    `json:"id"`
	URL   string    `json:"url"`
	Title string    `json:"title"`
	Tags  []string  `json:"tags,omitempty"`
	Added time.Time `json:"added"`
}

// New builds a link with a fresh id. An empty title falls back to the host.
func New(rawURL, title, tags string, now time.Time) (Link, error) {
	clean, err := Normalize(rawURL)
	if err != nil {
		return Link{}, err
	}
	title = strings.TrimSpace(title)
	if title == "" {
		u, _ := url.Parse(clean)
		title = u.Host
	}
	return Link{
		ID:    uuid.NewString(),
		URL:   clean,
		Title: title,
		Tags:  ParseTags(tags),
		Added: now.UTC(),
	}, nil
}

// Normalize makes equal pages compare equal: it adds a missing scheme, lowers
// the host, and drops the fragment, a trailing slash, and utm_* parameters.
func Normalize(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty URL")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("URL has no host")
	}
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	u.Path = strings.TrimRight(u.Path, "/")
	q := u.Query()
	for name := range q {
		if strings.HasPrefix(name, "utm_") {
			q.Del(name)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
