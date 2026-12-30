package glob

import "strings"

// FilterKind says how a backend should compare a path.
type FilterKind int

const (
	// Literal matches exactly one path.
	Literal FilterKind = iota
	// Subpath matches a directory and everything under it.
	Subpath
	// Regex is an anchored regular expression that uses only escaped
	// literals, "[^/]", "[^/]*", ".*", "^", and "$".
	Regex
)

// Filter is a backend-neutral path test. A path matches a pattern exactly when
// it matches one of the pattern's filters.
type Filter struct {
	Kind FilterKind
	Text string
}

// Filters derives the path tests a backend needs. Text keeps the original
// letter case: the kernel folds case itself.
func (p Pattern) Filters() []Filter {
	if !p.ok {
		return nil
	}
	if p.Literal() {
		return []Filter{{Literal, p.text}}
	}
	if n := len(p.segs); p.segs[n-1].any {
		if head := (Pattern{segs: p.segs[:n-1], ok: true}); head.Literal() {
			return []Filter{{Subpath, head.render()}}
		}
	}

	// Each "**" either disappears or stands for one or more segments. The
	// second case is ".*" between slashes, so two expressions cover both.
	exprs := []string{"^"}
	for _, s := range p.segs {
		if !s.any {
			for j := range exprs {
				exprs[j] += "/" + s.regex()
			}
			continue
		}
		with := make([]string, len(exprs))
		for j := range exprs {
			with[j] = exprs[j] + "/.*"
		}
		exprs = append(exprs, with...)
	}
	out := make([]Filter, len(exprs))
	for i, e := range exprs {
		out[i] = Filter{Regex, e + "$"}
	}
	return out
}

func (s segment) regex() string {
	if strings.Join(s.raw, "") == "" {
		return "[^/][^/]*" // a segment is never empty, so "/*" does not match "/"
	}
	quoted := make([]string, len(s.raw))
	for i, r := range s.raw {
		quoted[i] = quoteRegex(r)
	}
	return strings.Join(quoted, "[^/]*")
}

func quoteRegex(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`\.+*?()|[]{}^$`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
