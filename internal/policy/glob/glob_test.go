package glob

import (
	"regexp"
	"strings"
	"testing"
)

func mustParse(t testing.TB, text string) Pattern {
	t.Helper()
	p, err := Parse(text)
	if err != nil {
		t.Fatalf("Parse(%q): %v", text, err)
	}
	return p
}

func TestMatch(t *testing.T) {
	tests := []struct {
		pattern string
		yes, no []string
	}{
		{"/a/b", []string{"/a/b", "/A/B"}, []string{"/a", "/a/b/c", "/a/bc"}},
		{"/a/*", []string{"/a/b", "/a/.hidden", "/a/b c"}, []string{"/a", "/a/b/c"}},
		{"/a/**", []string{"/a", "/a/b", "/a/.b/c"}, []string{"/ab", "/", "/b"}},
		{"/a/**/b", []string{"/a/b", "/a/x/b", "/a/x/y/b", "/a/b/b"}, []string{"/a/xb", "/a/b/c", "/b"}},
		{"/a/**/b/**", []string{"/a/b", "/a/x/b/y/z"}, []string{"/a", "/a/x"}},
		{"/**/.env", []string{"/.env", "/a/.env", "/a/b/.ENV"}, []string{"/a/.env/x", "/a/x.env", "/a/.env.local"}},
		{"/a/*.go", []string{"/a/.go", "/a/x.go"}, []string{"/a/xgo", "/a/x.go.bak"}},
		{"/a/x*y*z", []string{"/a/xyz", "/a/x1y2z", "/a/xyyz"}, []string{"/a/xz", "/a/xzy"}},
		{"/a/ab*ba", []string{"/a/abba", "/a/abxba"}, []string{"/a/aba"}},
		{"/a b/(c)[d]{e}.+^$|?", []string{"/a b/(c)[d]{e}.+^$|?"}, []string{"/a b/c", "/a b/(c)[d]{e}x+^$|?"}},
		{`/a/q"u\o`, []string{`/a/q"u\o`}, []string{"/a/quo"}},
		{"/caf\u00e9/*", []string{"/cafe\u0301/x", "/CAF\u00c9/x"}, []string{"/cafe/x"}},
		{"/", []string{"/"}, []string{"/a"}},
		{"/**", []string{"/", "/a", "/a/b"}, nil},
		{"/a/**/**", []string{"/a", "/a/b"}, []string{"/b"}},
	}
	for _, tt := range tests {
		p := mustParse(t, tt.pattern)
		for _, path := range tt.yes {
			if !p.Match(path) {
				t.Errorf("%q should match %q", tt.pattern, path)
			}
		}
		for _, path := range tt.no {
			if p.Match(path) {
				t.Errorf("%q should not match %q", tt.pattern, path)
			}
		}
	}
}

func TestParseErrors(t *testing.T) {
	tests := map[string]string{
		"a/b":                  "not absolute",
		"/a/":                  "trailing",
		"/a//b":                "empty segment",
		"/a/../b":              `".."`,
		"/a/x**":               "whole segment",
		"/a\nb":                "control character",
		"/a\xff":               "UTF-8",
		"/**/a/**/b/**/c/**/d": "at most",
	}
	for text, want := range tests {
		_, err := Parse(text)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%q) error = %v, want it to mention %q", text, err, want)
		}
	}
}

func TestBaseIsLiteral(t *testing.T) {
	p, err := Under("/w/a*b", "/**")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Match("/w/a*b/x") || p.Match("/w/aXb/x") {
		t.Fatal(`"*" in the base directory was treated as a wildcard`)
	}
}

func TestCovers(t *testing.T) {
	tests := []struct {
		p, q string
		want bool
	}{
		{"/a/**", "/a/b", true}, {"/a/**", "/a", true}, {"/a/**", "/a/*/c/**", true},
		{"/a/*", "/a/x*", true}, {"/a/*", "/a/**", false}, {"/a/*/**", "/a/**", false},
		{"/a/b", "/a/**", false}, {"/a/**/c", "/a/**/c", true}, {"/a/**", "/ab/**", false},
		{"/a/x*", "/a/x*", true}, {"/a/x*", "/a/*", false},
	}
	for _, tt := range tests {
		if got := mustParse(t, tt.p).Covers(mustParse(t, tt.q)); got != tt.want {
			t.Errorf("%q covers %q = %v, want %v", tt.p, tt.q, got, tt.want)
		}
	}
}

func TestDirAndRebase(t *testing.T) {
	p := mustParse(t, "/tmp/x/*.go")
	if p.Dir() != "/tmp/x" {
		t.Fatalf("Dir = %q", p.Dir())
	}
	q, err := p.Rebase("/private/tmp/x")
	if err != nil || q.String() != "/private/tmp/x/*.go" {
		t.Fatalf("Rebase = %q, %v", q, err)
	}
}

// naive is the reference matcher: character by character, no shortcuts.
func naive(pat, path string) bool {
	if strings.HasSuffix(pat, "/**") {
		if naive(strings.TrimSuffix(pat, "/**"), path) {
			return true
		}
	}
	switch {
	case pat == "":
		return path == ""
	case strings.HasPrefix(pat, "/**/"):
		if naive(pat[3:], path) {
			return true
		}
		fallthrough
	case pat == "/**":
		if !strings.HasPrefix(path, "/") || len(path) < 2 {
			return false
		}
		rest := path[1:]
		i := strings.IndexByte(rest, '/')
		if i < 0 {
			return pat == "/**" // one last segment swallowed
		}
		return naive(pat, rest[i:]) || pat == "/**"
	case pat[0] == '*':
		return naive(pat[1:], path) || (path != "" && path[0] != '/' && naive(pat, path[1:]))
	}
	return path != "" && pat[0] == path[0] && naive(pat[1:], path[1:])
}

func matchFilters(t *testing.T, p Pattern, path string) bool {
	path = Fold(path)
	for _, f := range p.Filters() {
		text := Fold(f.Text)
		switch f.Kind {
		case Literal:
			if path == text {
				return true
			}
		case Subpath:
			if path == text || strings.HasPrefix(path, strings.TrimSuffix(text, "/")+"/") {
				return true
			}
		case Regex:
			re, err := regexp.Compile("(?s)" + text)
			if err != nil {
				t.Fatalf("pattern %q gives invalid regex %q: %v", p, text, err)
			}
			if re.MatchString(path) {
				return true
			}
		}
	}
	return false
}

func FuzzMatch(f *testing.F) {
	for _, pat := range []string{"/a/b", "/a/*", "/a/**", "/**/b", "/a/**/b", "/a*b/*c/**", "/$", "/a$/**/x$", "/a.b/**/*", "/**"} {
		for _, path := range []string{"/", "/a", "/a/b", "/a/x/b", "/ab", "/aXb/c", "/a$/x$", "/a.b/c/d", "/aab/bc/d"} {
			f.Add(pat, path)
		}
	}
	f.Fuzz(func(t *testing.T, pat, path string) {
		if len(pat) > 40 || len(path) > 60 || !strings.HasPrefix(path, "/") || strings.Contains(path, "//") ||
			(len(path) > 1 && strings.HasSuffix(path, "/")) || checkText(path) != nil {
			return
		}
		p, err := Parse(pat)
		if err != nil {
			return
		}
		got := p.Match(path)
		ref := Fold(path)
		if ref == "/" {
			ref = ""
		}
		text := Fold(p.String())
		if text == "/" {
			text = ""
		}
		if want := naive(text, ref); got != want {
			t.Fatalf("Match(%q, %q) = %v, reference says %v", pat, path, got, want)
		}
		if fl := matchFilters(t, p, path); fl != got {
			t.Fatalf("filters of %q on %q say %v, matcher says %v", pat, path, fl, got)
		}
		if q, err := Under(path, ""); err == nil && p.Covers(q) != got {
			t.Fatalf("Covers disagrees with Match for %q and %q", pat, path)
		}
	})
}
