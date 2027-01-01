package config

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDefaults(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil || c.PageSize != 50 || c.DataFile != "links.json" {
		t.Errorf("Load = %+v, %v", c, err)
	}
}

func TestFileAndEnvironment(t *testing.T) {
	path := write(t, `{"addr": "127.0.0.1:9000", "page_size": 5}`)
	t.Setenv("LINKSHELF_DATA", "/data/shelf.json")
	c, err := Load(path)
	if err != nil || c.Addr != "127.0.0.1:9000" || c.PageSize != 5 || c.DataFile != "/data/shelf.json" {
		t.Errorf("Load = %+v, %v", c, err)
	}
}

func TestRejects(t *testing.T) {
	for _, text := range []string{"{", `{"page_size": 0}`} {
		if _, err := Load(write(t, text)); err == nil {
			t.Errorf("Load accepted %s", text)
		}
	}
}
