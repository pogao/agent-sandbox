// Package glob is the one implementation of path patterns. A pattern is parsed
// once, and both the matcher used by policy.Decide and the filters used by the
// Seatbelt compiler are derived from the same parsed form.
//
// Patterns are absolute. "*" matches any run of characters inside one path
// segment, including none and including a leading dot. "**" stands alone as a
// segment and matches any number of segments, so "dir/**" covers dir itself
// and everything below it. Every other character is literal.
//
// Matching ignores letter case and Unicode normalization, because the kernel
// does the same for sandbox rules on macOS volumes.
package glob

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// maxAny bounds the number of "**" segments, because each one that is not a
// plain trailing "**" doubles the number of regular expressions.
const maxAny = 3

type segment struct {
	any bool // "**"
	// parts are the literal pieces between "*" wildcards, so one part means
	// no wildcard. raw keeps the original spelling, parts are folded.
	raw   []string
	parts []string
}

func (s segment) literal() bool { return !s.any && len(s.parts) == 1 }

// Pattern is a parsed path pattern. The zero Pattern matches nothing.
type Pattern struct {
	text   string
	segs   []segment
	prefix string // folded literal text every match starts with
	ok     bool
}

// Parse reads an absolute pattern.
func Parse(text string) (Pattern, error) { return Under("/", text) }

// Under reads a pattern whose wildcards are relative to a base directory. The
// base is taken literally, so a "*" in a real directory name is not a
// wildcard. The rest starts with "/" or is empty.
func Under(base, rest string) (Pattern, error) {
	if err := checkText(base + rest); err != nil {
		return Pattern{}, err
	}
	if !strings.HasPrefix(base, "/") {
		return Pattern{}, fmt.Errorf("path %q is not absolute", base)
	}
	if rest != "" && !strings.HasPrefix(rest, "/") {
		return Pattern{}, errors.New(`pattern is not absolute; start it with "/", "~/", or a variable such as ${workspace}`)
	}

	var segs []segment
	for _, s := range splitPath(base) {
		segs = append(segs, segment{raw: []string{s}, parts: []string{Fold(s)}})
	}
	if rest != "" && rest != "/" {
		for s := range strings.SplitSeq(rest[1:], "/") {
			seg, err := parseSegment(s)
			if err != nil {
				return Pattern{}, err
			}
			if seg.any && len(segs) > 0 && segs[len(segs)-1].any {
				continue
			}
			segs = append(segs, seg)
		}
	}
	return build(segs)
}

func build(segs []segment) (Pattern, error) {
	p := Pattern{segs: segs, ok: true}
	n := 0
	for _, s := range segs {
		if s.any {
			n++
		}
	}
	if n > maxAny {
		return Pattern{}, fmt.Errorf(`pattern has %d "**" segments; at most %d are allowed`, n, maxAny)
	}
	p.text = p.render()

	var b strings.Builder
	for _, s := range segs {
		if s.any {
			break
		}
		b.WriteByte('/')
		b.WriteString(s.parts[0])
		if !s.literal() {
			break
		}
	}
	p.prefix = b.String()
	return p, nil
}

func checkText(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("pattern is not valid UTF-8")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return errors.New("pattern contains a control character")
		}
	}
	return nil
}

func parseSegment(s string) (segment, error) {
	switch {
	case s == "":
		return segment{}, errors.New(`pattern has an empty segment; remove the doubled or trailing "/" (write "dir/**" for everything under dir)`)
	case s == "." || s == "..":
		return segment{}, fmt.Errorf("pattern contains %q; write the resolved path", s)
	case s == "**":
		return segment{any: true}, nil
	case strings.Contains(s, "**"):
		return segment{}, fmt.Errorf(`"**" must be a whole segment, as in "a/**/b"; found %q`, s)
	}
	raw := strings.Split(s, "*")
	parts := make([]string, len(raw))
	for i, r := range raw {
		parts[i] = Fold(r)
	}
	return segment{raw: raw, parts: parts}, nil
}

// String returns the pattern in its source form, with the base expanded.
func (p Pattern) String() string { return p.text }

func (p Pattern) render() string {
	if len(p.segs) == 0 {
		return "/"
	}
	var b strings.Builder
	for _, s := range p.segs {
		b.WriteByte('/')
		if s.any {
			b.WriteString("**")
		} else {
			b.WriteString(strings.Join(s.raw, "*"))
		}
	}
	return b.String()
}

// Fold maps a path to the form used for comparison.
func Fold(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			// The kernel folds fully: "ß" equals "ss", and "ſ" equals "s".
			return norm.NFD.String(cases.Fold().String(norm.NFD.String(s)))
		}
	}
	return strings.ToLower(s)
}

// Path is a canonical absolute path, folded and split. Holding one path against
// many patterns prepares it once.
type Path struct {
	text  string
	names []string
}

func NewPath(path string) Path {
	text := Fold(path)
	return Path{text, splitPath(text)}
}

// Match reports whether the pattern covers a canonical absolute path.
func (p Pattern) Match(path string) bool { return p.MatchPath(NewPath(path)) }

func (p *Pattern) MatchPath(path Path) bool {
	// "/a/**" has the prefix "/a", which "/ab" also starts with; the full
	// comparison settles that.
	return p.ok && strings.HasPrefix(path.text, "/") && strings.HasPrefix(path.text, p.prefix) &&
		matchSegs(p.segs, path.names, segment.match)
}

// matchSegs matches names against segments, treating "**" as a star over whole
// segments. It backtracks only to the latest "**", which is enough for globs.
func matchSegs[T any](segs []segment, names []T, one func(segment, T) bool) bool {
	i, j, star, mark := 0, 0, -1, 0
	for j < len(names) {
		switch {
		case i < len(segs) && segs[i].any:
			star, mark = i, j
			i++
		case i < len(segs) && one(segs[i], names[j]):
			i++
			j++
		case star >= 0:
			mark++
			i, j = star+1, mark
		default:
			return false
		}
	}
	for i < len(segs) && segs[i].any {
		i++
	}
	return i == len(segs)
}

func (s segment) match(name string) bool {
	if len(s.parts) == 1 {
		return name == s.parts[0]
	}
	first, last := s.parts[0], s.parts[len(s.parts)-1]
	if len(name) < len(first)+len(last) || !strings.HasPrefix(name, first) || !strings.HasSuffix(name, last) {
		return false
	}
	name = name[len(first) : len(name)-len(last)]
	for _, mid := range s.parts[1 : len(s.parts)-1] {
		i := strings.Index(name, mid)
		if i < 0 {
			return false
		}
		name = name[i+len(mid):]
	}
	return true
}

func splitPath(path string) []string {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil
	}
	return strings.Split(path, "/")
}

// Covers reports whether p matches everything q matches. It may say no for
// patterns that overlap in unusual ways, never yes wrongly.
func (p Pattern) Covers(q Pattern) bool {
	if !p.ok || !q.ok {
		return false
	}
	return matchSegs(p.segs, q.segs, func(s, t segment) bool {
		if t.any {
			return false
		}
		if t.literal() {
			return s.match(t.parts[0])
		}
		if len(s.parts) == 2 && s.parts[0] == "" && s.parts[1] == "" {
			return true
		}
		return slices.Equal(s.parts, t.parts)
	})
}

// Literal reports whether the pattern names exactly one path.
func (p Pattern) Literal() bool {
	for _, s := range p.segs {
		if !s.literal() {
			return false
		}
	}
	return p.ok
}

// Dir returns the longest leading directory with no wildcard, in its original
// spelling. For a pattern without wildcards that is the path itself.
func (p Pattern) Dir() string {
	var b strings.Builder
	for _, s := range p.segs {
		if !s.literal() {
			break
		}
		b.WriteByte('/')
		b.WriteString(s.raw[0])
	}
	if b.Len() == 0 {
		return "/"
	}
	return b.String()
}

// Rebase replaces the directory returned by Dir, keeping the wildcards.
func (p Pattern) Rebase(dir string) (Pattern, error) {
	var segs []segment
	for _, s := range splitPath(dir) {
		segs = append(segs, segment{raw: []string{s}, parts: []string{Fold(s)}})
	}
	i := 0
	for i < len(p.segs) && p.segs[i].literal() {
		i++
	}
	return build(append(segs, p.segs[i:]...))
}

// Ancestors lists the directories above the pattern that can be named without
// ending in a wildcard. Moving one of them moves what the pattern covers.
// A directory matched only by a trailing "*" is left out, because a filter for
// it would also match every file beside it.
func (p Pattern) Ancestors() []Pattern {
	var out []Pattern
	for n := 1; n < len(p.segs); n++ {
		if !p.segs[n-1].literal() {
			continue
		}
		if a, err := build(p.segs[:n:n]); err == nil && !p.Covers(a) {
			out = append(out, a)
		}
	}
	return out
}
