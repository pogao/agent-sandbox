package generate

import (
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

var update = flag.Bool("update", false, "rewrite the golden files")

var placeholder = regexp.MustCompile(`\$?\{([a-z]+)([0-9]*)(:[a-z]+)?\}`)

// session builds one run from the templates in testdata/sessions. The seed
// decides everything that differs from run to run.
func session(t testing.TB, seed int, d policy.Dirs, parts ...string) *event.Trace {
	t.Helper()
	r := rand.New(rand.NewPCG(uint64(seed), 99))
	pick := func(from string, n int) string {
		var b strings.Builder
		for range n {
			b.WriteByte(from[r.IntN(len(from))])
		}
		return b.String()
	}
	const hex, digits, letters = "0123456789abcdef", "0123456789", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	day := fmt.Sprintf("2026-%02d-%02d", 1+r.IntN(12), 1+r.IntN(28))
	known := map[string]string{"{cwd}": punctuation.ReplaceAllString(d.Workspace, "-")}
	var lines strings.Builder
	for _, part := range parts {
		data, err := os.ReadFile(filepath.Join("testdata", "sessions", part+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if strings.HasPrefix(line, "#") {
				continue
			}
			lines.WriteString(placeholder.ReplaceAllStringFunc(line, func(p string) string {
				if v, ok := known[p]; ok {
					return v
				}
				if p[0] == '$' {
					return p // a policy variable
				}
				m := placeholder.FindStringSubmatch(p)
				n := 0
				fmt.Sscan(m[2], &n)
				var v string
				switch m[1] {
				case "hex":
					v = pick(hex, n)
				case "digits":
					v = pick("123456789", 1) + pick(digits, n-1)
				case "rand":
					v = pick(letters, n)
				case "uuid":
					v = strings.Join([]string{pick(hex, 8), pick(hex, 4), "4" + pick(hex, 3), "a" + pick(hex, 3), pick(hex, 12)}, "-")
				case "id":
					v = pick(hex, 12) + pick(letters, 14)
				case "pid":
					v = fmt.Sprint(300 + r.IntN(99000))
				case "ms":
					v = "17" + pick(digits, 11)
				case "date":
					v = day
				case "stamp":
					v = fmt.Sprintf("%sT%02d_%02d_%02d_%03dZ", day, r.IntN(24), r.IntN(60), r.IntN(60), r.IntN(1000))
				case "port":
					v = fmt.Sprint(firstEphemeral + r.IntN(16000))
				default:
					t.Fatalf("unknown placeholder %s in %s", p, part)
				}
				if m[3] != "" {
					known[p] = v
				}
				return v
			}) + "\n")
		}
	}
	trace := traceOf("observe", d, lines.String())
	trace.Agent = parts[0]
	trace.EnvNames = []string{"PATH", "HOME", "TERM", strings.ToUpper(parts[0]) + "_CONFIG_DIR", "SSH_AUTH_SOCK", "GH_TOKEN"}
	return trace
}

// cellDirs is how the evaluation runs an agent: everything below one throwaway
// directory, whose name changes.
func cellDirs(seed int) policy.Dirs {
	r := rand.New(rand.NewPCG(uint64(seed), 5))
	cell := fmt.Sprintf("/private/tmp/asbx-eval-%d", 1_000_000_000+r.IntN(1_000_000_000))
	return policy.Dirs{Home: cell + "/home", RealHome: "/Users/dev", Workspace: cell + "/ws", Tmp: cell + "/tmp"}
}

// The main quality measure (docs/evaluation.md §10.3, stability): a draft from
// one run must fit the next run of the same task, where every random name is
// different.
func TestHeldOutRuns(t *testing.T) {
	sameHome := func(int) policy.Dirs { return devDirs }
	for _, c := range []struct {
		name  string
		dirs  func(int) policy.Dirs
		parts []string
	}{
		{"opencode go", sameHome, []string{"opencode", "go-test", "git"}},
		{"opencode go in cells", cellDirs, []string{"opencode", "go-test", "go-get", "git"}},
		{"opencode node", cellDirs, []string{"opencode", "npm", "git"}},
		{"claude go", sameHome, []string{"claude", "go-test", "go-get", "git"}},
		{"claude node in cells", cellDirs, []string{"claude", "npm", "git"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := draft(t, setting("default"), session(t, 0, c.dirs(0), c.parts...))
			text := d.YAML()
			// The goal is 25 once presets for the agent and the toolchain are
			// factored out. Here only base is.
			if len(d.Rules) > 30 {
				t.Errorf("%d rules, more than an author can be asked to read", len(d.Rules))
			}
			for _, r := range d.Rules {
				if r.Severity() == Broad {
					t.Errorf("broad: %s", r.Pattern)
				}
			}
			for seed := 1; seed <= 20; seed++ {
				next := session(t, seed, c.dirs(seed), c.parts...)
				if no, _ := refused(resolved(t, text, next), next); len(no) > 0 {
					t.Fatalf("run %d is denied %+v\n%s", seed, no, text)
				}
			}
			t.Logf("%d rules", len(d.Rules))
		})
	}
}

func TestGoldenDrafts(t *testing.T) {
	for name, parts := range map[string][]string{
		"opencode-go": {"opencode", "go-test", "git"},
		"claude-node": {"claude", "npm", "git"},
	} {
		d := draft(t, setting("default"), session(t, 1, devDirs, parts...), session(t, 2, devDirs, parts...))
		golden(t, name+".yaml", d.YAML())
		golden(t, name+".review.md", d.Review())
		resolved(t, d.YAML(), observed(""))
	}
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs from the golden file; run go test ./internal/generate -update and read the diff\n%s", name, got)
	}
}
