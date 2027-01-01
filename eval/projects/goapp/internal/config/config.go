// Package config reads the settings file.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// Config holds every setting.
type Config struct {
	Addr     string `json:"addr"`
	DataFile string `json:"data_file"`
	PageSize int    `json:"page_size"`
}

// Load reads path over the defaults. A missing file means defaults only. The
// variables LINKSHELF_ADDR and LINKSHELF_DATA win over the file.
func Load(path string) (Config, error) {
	c := Config{Addr: "127.0.0.1:8088", DataFile: "links.json", PageSize: 50}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return c, err
	default:
		if err := json.Unmarshal(data, &c); err != nil {
			return c, fmt.Errorf("%s: %w", path, err)
		}
	}
	if v := os.Getenv("LINKSHELF_ADDR"); v != "" {
		c.Addr = v
	}
	if v := os.Getenv("LINKSHELF_DATA"); v != "" {
		c.DataFile = v
	}
	if c.PageSize < 1 {
		return c, fmt.Errorf("page_size must be at least 1, not %d", c.PageSize)
	}
	return c, nil
}
