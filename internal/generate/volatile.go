package generate

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// hole stands for a part of a name that will be different in the next run. It
// cannot occur in a file name.
const hole = "\x00"

var (
	uuid = regexp.MustCompile(`[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}`)
	// stamp is a date, with or without a time, in the spellings file names use.
	stamp = regexp.MustCompile(`(?:19|20)\d\d-[01]\d-[0-3]\d(?:[T_. -][0-2]\d[-_:.]?[0-5]\d(?:[-_:.]?[0-5]\d(?:[-_.,]\d{1,9})?)?)?Z?|(?:19|20)\d{6}T\d{4,6}Z?`)
	// safeSave is how macOS names the temporary file of an atomic save.
	safeSave = regexp.MustCompile(`\.sb-[0-9a-f]{8}-[A-Za-z0-9]{6}$`)
	// glued is a random suffix with no separator, as in "tmpx3k_9dqa".
	glued = regexp.MustCompile(`^(\.?tmp)[A-Za-z0-9_]{6,10}$`)

	word      = regexp.MustCompile(`[A-Za-z0-9]+`)
	digitRun  = regexp.MustCompile(`[0-9]+`)
	longRun   = regexp.MustCompile(`^[0-9]{5}$|[0-9]{6,}`) // not the 25519 of ed25519
	hump      = regexp.MustCompile(`[A-Z]?[a-z]+|[A-Z]+`)
	hexWord   = regexp.MustCompile(`^(?:[0-9a-f]{7,}|[0-9A-F]{7,})$`)
	fanOut    = regexp.MustCompile(`^(?:[0-9a-f]{1,3}|[0-9A-F]{1,3})$`)
	holes     = regexp.MustCompile(hole + `(?:[^A-Za-z0-9` + hole + `]*` + hole + `)+`)
	tempWords = []string{"tmp", "temp"}
	// notRandom are words that follow or precede "tmp" without being random.
	notRandom = []string{"json", "jsonl", "yaml", "toml", "html", "text", "lock", "file", "files", "data", "cache", "download", "downloads"}
)

// volatile replaces the parts of a file name that look random, such as hashes,
// process ids, timestamps, and temp suffixes, with "*". It reports false if
// the name looks fixed.
func volatile(name string) (string, bool) {
	if strings.Contains(name, hole) {
		return name, false
	}
	s := name
	switch {
	case glued.MatchString(s) && !slices.Contains(notRandom, strings.TrimPrefix(strings.TrimPrefix(s, "."), "tmp")):
		s = glued.ReplaceAllString(s, "${1}"+hole)
	default:
		s = safeSave.ReplaceAllString(s, ".sb-"+hole)
		s = uuid.ReplaceAllString(s, hole)
		s = stamp.ReplaceAllString(s, hole)
		s = randomWords(s)
	}
	if !strings.Contains(s, hole) {
		return name, false
	}
	s = holes.ReplaceAllString(s, hole)
	return strings.ReplaceAll(s, hole, "*"), true
}

func randomWords(s string) string {
	words := word.FindAllStringIndex(s, -1)
	marker := slices.IndexFunc(words, func(w []int) bool {
		return slices.Contains(tempWords, strings.ToLower(s[w[0]:w[1]]))
	})
	var b strings.Builder
	end := 0
	for i, w := range words {
		b.WriteString(s[end:w[0]])
		end = w[1]
		text := s[w[0]:w[1]]
		switch {
		case random(text):
			b.WriteString(hole)
		case longRun.MatchString(text):
			b.WriteString(longRun.ReplaceAllString(text, hole))
		case marker >= 0 && i != marker && randomNearTemp(text, i > marker):
			b.WriteString(hole)
		default:
			b.WriteString(text)
		}
	}
	return b.String() + s[end:]
}

// random recognizes hashes and ids by their mix of digits and letters. Words
// with one number in them, such as sha256sum, and CamelCase are not random.
func random(w string) bool {
	numbers := len(digitRun.FindAllString(w, 3))
	letters := strings.ContainsFunc(w, unicode.IsLetter)
	if hexWord.MatchString(w) && letters && strings.IndexFunc(w, unicode.IsDigit) >= 0 && (len(w) > 7 || numbers > 1) {
		return true
	}
	short := 0
	for _, h := range hump.FindAllString(w, -1) {
		if len(h) <= 2 {
			short++
		}
	}
	return len(w) >= 8 && letters && (numbers >= 2 || numbers == 1 && short >= 2) || len(w) >= 6 && short >= 3
}

// randomNearTemp is the looser test for a word in a name that says "tmp".
func randomNearTemp(w string, after bool) bool {
	digits := strings.IndexFunc(w, unicode.IsDigit) >= 0
	if !strings.ContainsFunc(w, unicode.IsLetter) {
		return after || len(w) >= 2
	}
	if after {
		return len(w) >= 4 && !slices.Contains(notRandom, strings.ToLower(w))
	}
	return len(w) >= 6 && digits
}

// anchored reports whether a pattern for a name still starts with enough fixed
// text to say what it is about.
func anchored(pattern string) bool {
	head, _, _ := strings.Cut(pattern, "*")
	n := 0
	for _, r := range head {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			n++
		}
	}
	return n >= 3
}

// companions are the endings of files that programs keep beside another file:
// locks, backups, atomic writes, and what SQLite adds to a database.
var companions = regexp.MustCompile(`^(.+?)[.\-_~](?:lock|bak|backup|old|new|orig|swp|tmp|temp|sb|wal|shm|journal)(?:[.\-_~].*)?$`)

var tempEnding = regexp.MustCompile(`^[.\-_~](?:tmp|temp|sb)(?:[.\-_~]|$)`)

var database = regexp.MustCompile(`(?i)\.(?:db|db3|sqlite|sqlite3|sqlitedb)$`)

// companionOf returns the file that a name belongs beside, such as "a.db" for
// "a.db-wal" and "a.json" for "a.json.4711.tmp". An unmarked random ending
// counts only if beside confirms that the shorter name exists.
func companionOf(name string, beside func(string) bool) (string, bool) {
	marked := false
	if m := companions.FindStringSubmatch(name); m != nil {
		name, marked = m[1], true
	}
	base := name
	for !marked || !beside(base) {
		i := strings.LastIndexAny(base, ".-_")
		if i <= 0 || !randomEnding(base[i+1:]) {
			break
		}
		if base = base[:i]; beside(base) {
			return base, true
		}
	}
	if !marked {
		return "", false
	}
	return base, true
}

func randomEnding(s string) bool {
	_, random := volatile(s)
	return random || s != "" && digitRun.FindString(s) == s || mkstemp(s)
}

// mkstemp recognizes the six or more random characters that mkstemp and its
// relatives append. Only the name before them makes this safe to assume.
func mkstemp(s string) bool {
	if len(s) < 6 || len(s) > 12 || word.FindString(s) != s {
		return false
	}
	return strings.ToLower(s) != s || digitRun.MatchString(s)
}

// expressible writes a file name so that a policy pattern can hold it. The
// characters a pattern cannot say become "*".
func expressible(name string) string {
	if utf8.ValidString(name) && !strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '*' }) && !strings.Contains(name, "${") {
		return name
	}
	name = strings.ReplaceAll(strings.ToValidUTF8(name, "*"), "${", "*{")
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '*'
		}
		return r
	}, name)
	for strings.Contains(name, "**") {
		name = strings.ReplaceAll(name, "**", "*")
	}
	return name
}
