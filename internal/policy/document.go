package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
	"github.com/goccy/go-yaml/token"
)

// Origin says where a rule was written.
type Origin struct {
	File string
	Line int
	Col  int
}

func (o Origin) String() string {
	if o.Line == 0 {
		return o.File
	}
	return fmt.Sprintf("%s:%d:%d", o.File, o.Line, o.Col)
}

// Error is a problem at a known place in a policy file. Msg says what is wrong
// and how to fix it.
type Error struct {
	Origin Origin
	Msg    string
}

func (e *Error) Error() string { return e.Origin.String() + ": " + e.Msg }

// Text is a string from a policy file with its position.
type Text struct {
	Value  string
	Origin Origin
}

// Setting is one env.set entry.
type Setting struct {
	Name  Text
	Value Text
}

// Document is one or more policy files merged but not yet resolved: variables
// are unexpanded, and patterns are unparsed.
type Document struct {
	Description string
	Extends     []Text

	Read, Write, Deny   []Text
	DenyWrite           []Text
	GuardWrite          []Text
	WatchWrite          []Text
	NotNeeded           []Text
	NetAllow, NetDeny   []Text
	NetNotTLS           []Text
	NetEncryptedHello   []Text
	ExecDefault         Text
	ExecAllow, ExecDeny []Text
	EnvPass             []Text
	EnvSet              []Setting
	HomeMode            Text
	CopyIn              []Text
	MachLookup          []Text
	MachNotNeeded       []Text
	RawSBPL             []Text

	// PackageProxy is the base URL of a package proxy with pkgwarden's
	// layout, and PackageRegistries the URL of one ecosystem each, by name.
	// Either closes the public registries (packages.go).
	PackageProxy      Text
	PackageRegistries []Setting

	// Files are the policy files on disk that were merged into this one. A run
	// never lets the agent write to them.
	Files []string

	// Whether a file, rather than a preset, chose ExecDefault, HomeMode,
	// PackageProxy, and each of PackageRegistries.
	execByFile, homeByFile, proxyByFile bool
	registryByFile                      []bool
}

// List is one list of a document.
type List struct {
	Section string // as in Rule
	Texts   *[]Text
}

// Lists names every list of the document but extends.
func (d *Document) Lists() []List {
	return []List{
		{"filesystem.read", &d.Read}, {"filesystem.write", &d.Write},
		{"filesystem.deny", &d.Deny}, {"filesystem.deny_write", &d.DenyWrite},
		{"filesystem.guard_write", &d.GuardWrite}, {"filesystem.watch_write", &d.WatchWrite}, {"filesystem.not_needed", &d.NotNeeded},
		{"network.allow", &d.NetAllow}, {"network.deny", &d.NetDeny}, {"network.not_tls", &d.NetNotTLS}, {"network.encrypted_hello", &d.NetEncryptedHello},
		{"exec.allow", &d.ExecAllow}, {"exec.deny", &d.ExecDeny},
		{"env.pass", &d.EnvPass}, {"home.copy_in", &d.CopyIn},
		{"platform.macos.mach_lookup", &d.MachLookup}, {"platform.macos.not_needed", &d.MachNotNeeded},
		{"platform.macos.raw_sbpl", &d.RawSBPL},
	}
}

// Add appends an entry to the list of a section.
func (d *Document) Add(section string, t Text) {
	for _, l := range d.Lists() {
		if l.Section == section {
			*l.Texts = append(*l.Texts, t)
		}
	}
}

// parseDocument reads one policy file. Every unknown key, wrong type, and
// misplaced value is an error with its position.
func parseDocument(name string, data []byte) (*Document, error) {
	p := docParser{file: name, doc: &Document{}}
	file, err := parser.ParseBytes(data, 0)
	if err != nil {
		return nil, p.syntaxError(err)
	}
	var body ast.Node
	for _, d := range file.Docs {
		if d.Body == nil {
			continue
		}
		if body != nil {
			return nil, p.errorf(d.Body, "a policy file holds one YAML document; remove the extra one")
		}
		body = d.Body
	}
	if body == nil {
		return nil, &Error{Origin{File: name, Line: 1, Col: 1}, `the policy is empty; it needs at least "version: 0"`}
	}
	if err := p.top(body); err != nil {
		return nil, err
	}
	return p.doc, nil
}

type docParser struct {
	file string
	doc  *Document
}

func (p *docParser) errorf(n ast.Node, format string, args ...any) error {
	return &Error{p.origin(n), fmt.Sprintf(format, args...)}
}

func (p *docParser) origin(n ast.Node) Origin {
	o := Origin{File: p.file, Line: 1, Col: 1}
	if tk := n.GetToken(); tk != nil && tk.Position != nil {
		o.Line, o.Col = tk.Position.Line, tk.Position.Column
	}
	return o
}

// field handles the value of one key.
type field func(key, value ast.Node) error

// mapping walks a YAML mapping, rejecting unknown and repeated keys.
func (p *docParser) mapping(n ast.Node, where string, fields map[string]field) error {
	pairs, err := p.pairs(n, where)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, kv := range pairs {
		key := kv.Key.String()
		f, ok := fields[key]
		if !ok {
			return p.errorf(kv.Key, "unknown key %q%s; allowed keys are %s", key, where, keyList(fields))
		}
		if seen[key] {
			return p.errorf(kv.Key, "key %q appears twice%s", key, where)
		}
		seen[key] = true
		if err := f(kv.Key, kv.Value); err != nil {
			return err
		}
	}
	return nil
}

func (p *docParser) pairs(n ast.Node, where string) ([]*ast.MappingValueNode, error) {
	switch n := n.(type) {
	case *ast.MappingNode:
		return n.Values, nil
	case *ast.MappingValueNode:
		return []*ast.MappingValueNode{n}, nil
	case *ast.NullNode:
		return nil, nil
	}
	return nil, p.errorf(n, "expected a mapping of keys to values%s, found %s", where, describeNode(n))
}

func keyList(fields map[string]field) string {
	var keys []string
	for k := range fields {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return strings.Join(keys, ", ")
}

func (p *docParser) top(body ast.Node) error {
	d := p.doc
	version := false
	err := p.mapping(body, "", map[string]field{
		"version": func(_, v ast.Node) error {
			version = true
			if n, ok := v.(*ast.IntegerNode); !ok || n.String() != "0" {
				return p.errorf(v, "version must be 0, found %s", v.String())
			}
			return nil
		},
		"description": func(_, v ast.Node) error {
			t, err := p.text(v, "description")
			d.Description = t.Value
			return err
		},
		"extends": p.list(&d.Extends),
		"filesystem": p.section("filesystem", map[string]field{
			"read":        p.list(&d.Read),
			"write":       p.list(&d.Write),
			"deny":        p.list(&d.Deny),
			"deny_write":  p.list(&d.DenyWrite),
			"guard_write": p.list(&d.GuardWrite),
			"watch_write": p.list(&d.WatchWrite),
			"not_needed":  p.list(&d.NotNeeded),
		}),
		"network": p.section("network", map[string]field{"allow": p.list(&d.NetAllow), "deny": p.list(&d.NetDeny), "not_tls": p.list(&d.NetNotTLS), "encrypted_hello": p.list(&d.NetEncryptedHello)}),
		"exec": p.section("exec", map[string]field{
			"default": p.choice(&d.ExecDefault, "allow", "deny"),
			"allow":   p.list(&d.ExecAllow),
			"deny":    p.list(&d.ExecDeny),
		}),
		"env": p.section("env", map[string]field{"pass": p.list(&d.EnvPass), "set": p.settings}),
		"home": p.section("home", map[string]field{
			"mode":    p.choice(&d.HomeMode, "real", "throwaway"),
			"copy_in": p.list(&d.CopyIn),
		}),
		"platform": p.section("platform", map[string]field{
			"macos": p.section("platform.macos", map[string]field{
				"mach_lookup": p.list(&d.MachLookup),
				"not_needed":  p.list(&d.MachNotNeeded),
				"raw_sbpl": func(k, v ast.Node) error {
					t, err := p.text(v, "raw_sbpl")
					if err == nil {
						d.RawSBPL = append(d.RawSBPL, t)
					}
					return err
				},
			}),
		}),
		"packages": p.section("packages", map[string]field{
			"proxy":      p.packageURL("packages.proxy", func(t Text) { d.PackageProxy = t }),
			"registries": p.section("packages.registries", p.registries()),
		}),
	})
	if err != nil {
		return err
	}
	if !version {
		return &Error{Origin{File: p.file, Line: 1, Col: 1}, `missing "version: 0"`}
	}
	return nil
}

func (p *docParser) section(name string, fields map[string]field) field {
	return func(_, v ast.Node) error { return p.mapping(v, " in "+name, fields) }
}

func (p *docParser) list(dst *[]Text) field {
	return func(key, v ast.Node) error {
		switch n := v.(type) {
		case *ast.NullNode:
			return nil
		case *ast.SequenceNode:
			for _, item := range n.Values {
				t, err := p.text(item, key.String()+" entry")
				if err != nil {
					return err
				}
				*dst = append(*dst, t)
			}
			return nil
		}
		return p.errorf(v, `%s must be a list; write each entry on its own line starting with "- "`, key.String())
	}
}

func (p *docParser) choice(dst *Text, options ...string) field {
	return func(key, v ast.Node) error {
		t, err := p.text(v, key.String())
		if err != nil {
			return err
		}
		if !slices.Contains(options, t.Value) {
			return p.errorf(v, "%s must be one of %s, found %q", key.String(), strings.Join(options, ", "), t.Value)
		}
		*dst = t
		return nil
	}
}

// packageURL reads the URL of a package proxy.
func (p *docParser) packageURL(what string, set func(Text)) field {
	return func(_, v ast.Node) error {
		t, err := p.text(v, what)
		if err != nil {
			return err
		}
		if err := CheckPackageURL(t.Value); err != nil {
			return p.errorf(v, "%s %q: %v", what, t.Value, err)
		}
		set(t)
		return nil
	}
}

// registries reads packages.registries: one URL for each ecosystem named.
func (p *docParser) registries() map[string]field {
	fields := map[string]field{}
	for _, eco := range Ecosystems {
		fields[eco.Name] = func(k, v ast.Node) error {
			return p.packageURL("packages.registries."+eco.Name, func(t Text) {
				p.doc.PackageRegistries = append(p.doc.PackageRegistries, Setting{Text{eco.Name, p.origin(k)}, t})
			})(k, v)
		}
	}
	return fields
}

func (p *docParser) settings(_, v ast.Node) error {
	pairs, err := p.pairs(v, " in env.set")
	if err != nil {
		return err
	}
	for _, kv := range pairs {
		name := Text{kv.Key.String(), p.origin(kv.Key)}
		if s, ok := kv.Key.(*ast.StringNode); ok {
			name.Value = s.Value
		}
		var val Text
		switch n := kv.Value.(type) {
		case *ast.IntegerNode, *ast.FloatNode, *ast.BoolNode:
			val = Text{n.GetToken().Value, p.origin(n)}
		default:
			if val, err = p.text(kv.Value, "env.set."+name.Value); err != nil {
				return err
			}
		}
		for _, s := range p.doc.EnvSet {
			if s.Name.Value == name.Value {
				return p.errorf(kv.Key, "variable %q is set twice", name.Value)
			}
		}
		p.doc.EnvSet = append(p.doc.EnvSet, Setting{name, val})
	}
	return nil
}

// text reads a string. Numbers, booleans, and nulls are rejected with a hint,
// because YAML turns some plausible entries into them.
func (p *docParser) text(n ast.Node, what string) (Text, error) {
	switch n := n.(type) {
	case *ast.StringNode:
		// YAML joins an unquoted text that continues on the next line, so a
		// list entry with one space too many would vanish into the one above.
		if tk := n.GetToken(); tk.Type == token.StringType && strings.Contains(strings.TrimSpace(tk.Origin), "\n") {
			return Text{}, p.errorf(n, "%s continues on the next line; check the indentation there, or put the text in quotes", what)
		}
		return Text{n.Value, p.origin(n)}, nil
	case *ast.LiteralNode:
		return Text{n.Value.Value, p.origin(n)}, nil
	case *ast.NullNode:
		if n.GetToken().Value == "~" {
			return Text{}, p.errorf(n, `YAML reads a bare ~ as "nothing"; write "~" in quotes, or ~/** for everything under it`)
		}
		return Text{}, p.errorf(n, "%s is empty", what)
	case *ast.AliasNode, *ast.AnchorNode, *ast.TagNode:
		return Text{}, p.errorf(n, `%s starts with a character YAML treats specially (*, &, or !); put it in quotes`, what)
	}
	return Text{}, p.errorf(n, "%s must be a string, found %s; put it in quotes if you meant text", what, describeNode(n))
}

func describeNode(n ast.Node) string {
	switch n.(type) {
	case *ast.SequenceNode:
		return "a list"
	case *ast.MappingNode, *ast.MappingValueNode:
		return "a mapping"
	case *ast.IntegerNode, *ast.FloatNode:
		return "a number"
	case *ast.BoolNode:
		return "a true/false value"
	case *ast.NullNode:
		return "nothing"
	case *ast.StringNode, *ast.LiteralNode:
		return "text"
	}
	return "something else"
}

// syntaxError turns the YAML library's error into a positioned one, with a
// hint for the mistakes that policy entries invite.
func (p *docParser) syntaxError(err error) error {
	line, col, msg := splitYAMLError(err)
	hint := ""
	switch {
	case strings.Contains(msg, "alias") || strings.Contains(msg, "anchor"):
		hint = ` (entries that start with "*" need quotes, as in "*.example.com")`
	case strings.Contains(msg, "\t"):
		hint = " (YAML does not allow tabs for indentation)"
	}
	return &Error{Origin{p.file, line, col}, "invalid YAML: " + msg + hint}
}

// splitYAMLError reads "[line:col] message" and drops the source excerpt that
// follows on later lines.
func splitYAMLError(err error) (line, col int, msg string) {
	msg, _, _ = strings.Cut(err.Error(), "\n")
	if n, _ := fmt.Sscanf(msg, "[%d:%d]", &line, &col); n == 2 {
		_, msg, _ = strings.Cut(msg, "] ")
		return line, col, msg
	}
	return 1, 1, msg
}
