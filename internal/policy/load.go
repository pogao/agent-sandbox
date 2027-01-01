package policy

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Loader reads policy files and the presets they extend.
type Loader struct {
	// Presets holds NAME.yaml files, such as base.yaml and agent/opencode.yaml.
	Presets fs.FS
}

// Load merges the policy file, everything it extends, and then the overlays.
// Presets come first, in the order they are listed, so a later file can only
// add rules or replace single-valued settings. A deny always survives, because
// Decide lets deny beat allow whatever the order.
func (l Loader) Load(file string, overlays ...string) (*Document, error) {
	m := merger{loader: l, docs: map[string]*Document{}, doc: &Document{}}
	return m.files(file, append([]string{file}, overlays...))
}

// LoadBuiltin merges presets by name and then overlay files, which have the
// last word as they do after a policy file.
func (l Loader) LoadBuiltin(names []string, overlays ...string) (*Document, error) {
	m := merger{loader: l, docs: map[string]*Document{}, doc: &Document{}}
	for _, n := range names {
		if err := m.addPreset(Text{Value: n}); err != nil {
			return nil, err
		}
	}
	return m.files("preset:"+names[0], overlays)
}

func (m *merger) files(file string, list []string) (*Document, error) {
	for _, f := range list {
		abs, err := filepath.Abs(f)
		if err != nil {
			return nil, err
		}
		// A file that an earlier one extends is merged already, but as an
		// overlay its settings still have the last word.
		if done := m.docs[fileKey(abs)]; done != nil {
			m.doc.mergeSettings(done, true)
			continue
		}
		if err := m.addFile(abs, f, Origin{}); err != nil {
			return nil, err
		}
	}
	if m.doc.ExecDefault.Value == "" {
		return nil, &Error{Origin{File: file}, `exec.default is not set by this policy or its presets; add "exec: {default: allow}" or extend base`}
	}
	return m.doc, nil
}

// LoadPresets merges presets by name, without any policy file.
func (l Loader) LoadPresets(names ...string) (*Document, error) {
	m := merger{loader: l, docs: map[string]*Document{}, doc: &Document{}}
	for _, n := range names {
		if err := m.addPreset(Text{Value: n}); err != nil {
			return nil, err
		}
	}
	return m.doc, nil
}

type merger struct {
	loader Loader
	docs   map[string]*Document // the files and presets seen; nil while one is loading
	doc    *Document
}

func fileKey(path string) string {
	if r, err := filepath.EvalSymlinks(path); err == nil {
		path = r
	}
	return "file " + path
}

func (m *merger) addFile(path, shown string, from Origin) error {
	return m.add(fileKey(path), from, func() (*Document, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, positioned(from, "cannot read policy file: %v", err)
		}
		doc, err := parseDocument(shown, data)
		if err != nil {
			return nil, err
		}
		m.doc.Files = append(m.doc.Files, path)
		return doc, nil
	}, func(ext Text) error {
		if filepath.IsAbs(ext.Value) {
			return positioned(ext.Origin, "extends takes a preset name or a path relative to this file, not an absolute path")
		}
		if isFileRef(ext.Value) {
			return m.addFile(filepath.Join(filepath.Dir(path), ext.Value), filepath.Join(filepath.Dir(shown), ext.Value), ext.Origin)
		}
		return m.addPreset(ext)
	})
}

func (m *merger) addPreset(name Text) error {
	return m.add("preset "+name.Value, name.Origin, func() (*Document, error) {
		data, err := fs.ReadFile(m.loader.Presets, name.Value+".yaml")
		if err != nil {
			return nil, positioned(name.Origin, "no preset named %q; the presets are %s. To extend a file, write its relative path, such as ./common.yaml",
				name.Value, strings.Join(m.loader.PresetNames(), ", "))
		}
		return parseDocument("preset:"+name.Value, data)
	}, func(ext Text) error {
		if isFileRef(ext.Value) {
			return positioned(ext.Origin, "a preset can extend only other presets")
		}
		return m.addPreset(ext)
	})
}

func (m *merger) add(key string, from Origin, load func() (*Document, error), extend func(Text) error) error {
	if done, seen := m.docs[key]; done != nil {
		return nil
	} else if seen {
		return positioned(from, "extends forms a loop")
	}
	m.docs[key] = nil
	doc, err := load()
	if err != nil {
		return err
	}
	for _, ext := range doc.Extends {
		if err := extend(ext); err != nil {
			return err
		}
	}
	m.docs[key] = doc
	m.doc.merge(doc, strings.HasPrefix(key, "file "))
	return nil
}

func positioned(o Origin, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if o == (Origin{}) {
		return fmt.Errorf("%s", msg)
	}
	return &Error{o, msg}
}

func isFileRef(s string) bool {
	return strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasSuffix(s, ".yaml") || strings.HasSuffix(s, ".yml")
}

// PresetNames lists the presets that extends accepts.
func (l Loader) PresetNames() []string {
	var names []string
	if l.Presets == nil {
		return nil
	}
	fs.WalkDir(l.Presets, ".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".yaml") {
			names = append(names, strings.TrimSuffix(path, ".yaml"))
		}
		return nil
	})
	return names
}

// merge applies next on top of d.
func (d *Document) merge(next *Document, file bool) {
	if next.Description != "" {
		d.Description = next.Description
	}
	d.Extends = append(d.Extends, next.Extends...)
	from := next.Lists()
	for i, l := range d.Lists() {
		*l.Texts = append(*l.Texts, *from[i].Texts...)
	}
	d.mergeSettings(next, file)
}

// mergeSettings applies the single-valued settings. What a file sets replaces
// what came before it. A preset supplies only what no file has set, and never
// loosens another preset, because extending one for its reads must not switch
// a strict setting off (docs/design.md §5.1, rule 2).
func (d *Document) mergeSettings(next *Document, file bool) {
	set := func(dst *Text, byFile *bool, v Text, strict string) {
		if v.Value != "" && (file || dst.Value == "" || !*byFile && dst.Value != strict) {
			*dst, *byFile = v, file
		}
	}
	set(&d.ExecDefault, &d.execByFile, next.ExecDefault, "deny")
	set(&d.HomeMode, &d.homeByFile, next.HomeMode, "throwaway")
	for _, s := range next.EnvSet {
		d.EnvSet = slices.DeleteFunc(d.EnvSet, func(old Setting) bool { return old.Name.Value == s.Name.Value })
		d.EnvSet = append(d.EnvSet, s)
	}
	// The package proxy, key by key. Nothing can unset it: an empty URL is
	// refused when the file is read.
	set(&d.PackageProxy, &d.proxyByFile, next.PackageProxy, "")
	for _, s := range next.PackageRegistries {
		i := slices.IndexFunc(d.PackageRegistries, func(old Setting) bool { return old.Name.Value == s.Name.Value })
		if i < 0 {
			d.PackageRegistries = append(d.PackageRegistries, s)
			d.registryByFile = append(d.registryByFile, file)
		} else if file || !d.registryByFile[i] {
			d.PackageRegistries[i], d.registryByFile[i] = s, file
		}
	}
}

// SetPackageProxy sets packages.proxy, as an overlay would: it replaces what
// the files said. The origin names where the URL came from, such as a flag.
func (d *Document) SetPackageProxy(url string, from Origin) error {
	if err := CheckPackageURL(url); err != nil {
		return fmt.Errorf("%s %q: %w", from, url, err)
	}
	d.PackageProxy, d.proxyByFile = Text{Value: url, Origin: from}, true
	return nil
}
