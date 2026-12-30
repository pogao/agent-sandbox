package link

import (
	"testing"
	"time"
)

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"https://Example.com/Docs/":              "https://example.com/Docs",
		"example.com":                            "https://example.com",
		" http://example.com/a#part ":            "http://example.com/a",
		"https://example.com/?utm_source=x&id=7": "https://example.com?id=7",
	}
	for in, want := range cases {
		got, err := Normalize(in)
		if err != nil || got != want {
			t.Errorf("Normalize(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
}

func TestNormalizeRejects(t *testing.T) {
	for _, in := range []string{"", "ftp://example.com", "https://"} {
		if got, err := Normalize(in); err == nil {
			t.Errorf("Normalize(%q) = %q, want an error", in, got)
		}
	}
}

func TestNew(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	l, err := New("Example.com/", "", "Go, tools, go", now)
	if err != nil {
		t.Fatal(err)
	}
	if l.Title != "example.com" || l.ID == "" || !l.Added.Equal(now) || len(l.Tags) != 2 {
		t.Errorf("unexpected link: %+v", l)
	}
}
