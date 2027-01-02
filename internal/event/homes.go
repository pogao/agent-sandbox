package event

import (
	"cmp"
	"slices"
	"strings"
)

// Homes writes the homes of a run short in what asbx prints for people, as a
// policy writes them: ~ for the run's own home, and ${realhome} for the
// account's home when the run had another one. A path in the account's home
// holds the account's name, and people paste what asbx prints into issues.
// Where both homes fit, the longer one is used, so that a run's home inside
// the account's is still ~. Letter case is ignored, as macOS ignores it.
type Homes struct {
	Home, RealHome string
}

type shortDir struct{ dir, name string }

// dirs lists the homes to write short, the longer first.
func (h Homes) dirs() []shortDir {
	var out []shortDir
	if h.Home != "" && h.Home != "/" {
		out = append(out, shortDir{h.Home, "~"})
	}
	if h.RealHome != "" && h.RealHome != "/" && !strings.EqualFold(h.RealHome, h.Home) {
		out = append(out, shortDir{h.RealHome, "${realhome}"})
	}
	slices.SortStableFunc(out, func(a, b shortDir) int { return cmp.Compare(len(b.dir), len(a.dir)) })
	return out
}

// Path writes a path that lies in a home, or such a path after "unix:", with
// the home's short name.
func (h Homes) Path(p string) string {
	prefix := ""
	if rest, ok := strings.CutPrefix(p, "unix:"); ok {
		prefix, p = "unix:", rest
	}
	for _, d := range h.dirs() {
		if n, ok := startsIn(p, d.dir, "/"); ok {
			return prefix + d.name + p[n:]
		}
	}
	return prefix + p
}

// Text writes every path in text that lies in a home with the home's short
// name. Such a path starts the text or a line, or follows a space, a quote, a
// colon, an equals sign, a comma, or an opening parenthesis, and the home's
// name ends at a slash, a space, the end of a line, a quote, or punctuation.
// A path inside a name, such as /Users/dev in /private/Users/dev, is not one.
func (h Homes) Text(s string) string {
	dirs := h.dirs()
	if len(dirs) == 0 {
		return s
	}
	var b strings.Builder
next:
	for i := 0; i < len(s); {
		if i == 0 || strings.IndexByte(" \t\n\"'(:=,", s[i-1]) >= 0 {
			for _, d := range dirs {
				if n, ok := startsIn(s[i:], d.dir, "/ \t\n\"';:,)"); ok {
					b.WriteString(d.name)
					i += n
					continue next
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// startsIn reports whether s starts with dir, in any letter case, followed by
// its end or one of the bytes in ends, and how long dir is in s.
func startsIn(s, dir, ends string) (int, bool) {
	dir = strings.TrimSuffix(dir, "/")
	n := len(dir)
	if len(s) < n || !strings.EqualFold(s[:n], dir) {
		return 0, false
	}
	return n, len(s) == n || strings.IndexByte(ends, s[n]) >= 0
}
