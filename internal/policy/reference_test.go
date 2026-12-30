package policy

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

const referenceFile = "../../docs/policy-reference.md"

// Every example in the reference must be valid, and every key must have one.
func TestReferenceExamplesParse(t *testing.T) {
	data, err := os.ReadFile(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	blocks := regexp.MustCompile("(?s)```yaml\n(.*?)```").FindAllStringSubmatch(string(data), -1)
	all := ""
	for _, b := range blocks {
		text := b[1]
		all += text
		if !strings.Contains(text, "version: 0") {
			text = "version: 0\n" + text
		}
		doc, err := parseDocument("reference", []byte(text))
		if err != nil {
			t.Errorf("%v\n%s", err, text)
			continue
		}
		if _, err := (Resolver{Dirs: testDirs}).Resolve(doc); err != nil {
			t.Errorf("%v\n%s", err, text)
		}
	}
	for _, key := range []string{"version", "description", "extends", "read", "write", "deny", "allow", "default", "pass", "set", "mode", "copy_in", "mach_lookup", "raw_sbpl"} {
		if !strings.Contains(all, key+":") {
			t.Errorf("no example uses %q", key)
		}
	}
}

func TestReferenceNamesTheSensitiveList(t *testing.T) {
	data, err := os.ReadFile(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(data), "## The sensitive list")
	for _, entry := range sensitive {
		base := strings.TrimSuffix(entry, "/**")
		grouped := strings.Contains(base, "/Library/") || strings.Contains(base, "history") || strings.Contains(base, "sessions") ||
			strings.Contains(base, "password-store") || strings.Contains(base, "config/op") || strings.HasSuffix(base, ".env")
		if !grouped && !strings.Contains(section, "`"+base+"`") {
			t.Errorf("%s is on the sensitive list but not in the reference", entry)
		}
	}
}
