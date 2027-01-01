package ledger

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestAppendThenRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	want := []Entry{
		{Date: "2026-12-29", Task: "S0", Author: "implementer", Added: []string{"baseline sysctl-read"}, Where: "baseline", Kind: KindPreset, Needed: "yes", Reach: -1},
		{Date: "2026-12-30", Task: "go/t2", Round: 1, Author: "w3", Denied: []string{"fs.read /x"}, Added: []string{"filesystem.read /x"}, Where: "p.yaml", Kind: KindNoise, Needed: "no", Reach: 1},
	}
	for _, e := range want {
		if err := Append(path, e); err != nil {
			t.Fatal(err)
		}
	}
	got := readFile(t, path)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestAppendRejectsIncompleteEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	if err := Append(path, Entry{Date: "2026-12-29", Task: "x", Author: "y", Where: "z", Added: []string{"r"}, Kind: "other", Needed: "yes"}); err == nil {
		t.Fatal("an unknown kind was accepted")
	}
}

// The committed ledger must stay readable: entries are also written by hand.
func TestCommittedLedger(t *testing.T) {
	readFile(t, "../../docs/exception-ledger.jsonl")
}

func readFile(t *testing.T, path string) []Entry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := Read(f)
	if err != nil {
		t.Fatal(err)
	}
	return got
}
