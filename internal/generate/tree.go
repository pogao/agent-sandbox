package generate

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// node is one directory or file of the tree of paths that need a rule.
type node struct {
	name string
	hits []*access // events on this very path
	kids map[string]*node
}

func (n *node) add(segs []string, a *access) {
	if len(segs) == 0 {
		n.hits = append(n.hits, a)
		return
	}
	key := glob.Fold(segs[0])
	kid := n.kids[key]
	if kid == nil {
		kid = &node{name: segs[0]}
		if n.kids == nil {
			n.kids = map[string]*node{}
		}
		n.kids[key] = kid
	}
	kid.name = min(kid.name, segs[0]) // two spellings of one name
	kid.add(segs[1:], a)
}

func (n *node) leaf() bool { return len(n.kids) == 0 }

func (n *node) all() []*access {
	out := slices.Clone(n.hits)
	for _, k := range n.kids {
		out = append(out, k.all()...)
	}
	return out
}

// neverRenamed reports a temporary file that was denied, and so was never
// renamed to the file it was meant to become. That file needs the rule too.
func (n *node) neverRenamed(base string) bool {
	rest, ok := strings.CutPrefix(n.name, base)
	return ok && strings.LastIndexByte(base, '.') > 0 && tempEnding.MatchString(rest) &&
		slices.ContainsFunc(n.hits, func(a *access) bool { return a.Verdict == event.Deny })
}

// absorb merges another node into n.
func (n *node) absorb(o *node) {
	n.hits = append(n.hits, o.hits...)
	for key, k := range o.kids {
		if mine := n.kids[key]; mine != nil {
			mine.absorb(k)
			continue
		}
		if n.kids == nil {
			n.kids = map[string]*node{}
		}
		n.kids[key] = k
	}
}

// family is one or more entries of a directory that one name pattern covers.
type family struct {
	pattern string
	why     string
	members []*node
}

func (f *family) leaf() bool {
	return !slices.ContainsFunc(f.members, func(n *node) bool { return !n.leaf() })
}

func (f *family) node() *node {
	if len(f.members) == 1 {
		return f.members[0]
	}
	n := &node{name: f.pattern}
	for _, m := range f.members {
		n.absorb(m)
	}
	return n
}

// grower turns the paths used in one policy section into patterns. It walks
// down from the policy variables and stops at the first directory that can be
// granted whole.
type grower struct {
	*study
	Thresholds
	section string
	write   bool
	out     []Proposal
}

func (g *grower) grow(accesses []*access) []Proposal {
	roots := map[string]*node{}
	for _, a := range accesses {
		n := roots[a.at.root]
		if n == nil {
			n = &node{}
			roots[a.at.root] = n
		}
		n.add(a.at.segs, a)
	}
	for _, root := range slices.Sorted(maps.Keys(roots)) {
		g.walk(roots[root], place{root: root}, "")
	}
	return g.out
}

// emit proposes a pattern, unless it is aimed at the sensitive list.
func (g *grower) emit(at place, hits []*access, why string) bool {
	if len(hits) == 0 {
		return true
	}
	if strings.Contains(at.String(), "*") && !g.clearOfFloor(at, g.write) {
		return false
	}
	g.out = append(g.out, Proposal{Section: g.section, Pattern: at.String(), Why: why, from: hits})
	return true
}

// emitFile proposes a pattern for single paths. If it is aimed at the
// sensitive list, the paths are named exactly instead.
func (g *grower) emitFile(at place, hits []*access, why string) {
	if g.emit(at, hits, why) {
		return
	}
	exact := map[string][]*access{}
	for _, a := range hits {
		exact[a.at.String()] = append(exact[a.at.String()], a)
	}
	for _, same := range exact {
		p := place{root: same[0].at.root}
		for _, seg := range same[0].at.segs {
			p.segs = append(p.segs, expressible(seg))
		}
		g.emit(p, same, "")
	}
}

func (g *grower) walk(n *node, at place, why string) {
	fams := g.families(n, at)
	if reason := g.collapse(n, at, fams); reason != "" && g.emit(at.child("**"), n.all(), reason) {
		return
	}
	g.emitFile(at, n.hits, why)
	for _, f := range fams {
		if child := at.child(f.pattern); f.leaf() {
			hits := f.node().hits
			if reason := g.neverCreated(child, hits); reason != "" && g.emit(child.child("**"), hits, reason) {
				continue
			}
			g.emitFile(child, hits, f.why)
		} else {
			g.walk(f.node(), child, f.why)
		}
	}
}

// neverCreated recognizes a directory that a run was not allowed to create, and
// says why it is granted whole. What the run wanted to put into it cannot show
// before the directory exists.
func (g *grower) neverCreated(at place, hits []*access) string {
	refused := slices.ContainsFunc(hits, func(a *access) bool { return a.Verdict == event.Deny && a.RawOp == event.OpCreate })
	if !g.write || !g.StateDirs || !refused || strings.Contains(at.last(), "*") || holdsPrograms(at.last()) || g.isCeiling(at) {
		return ""
	}
	if isOneOf(packageDirs, at) {
		return "a store of downloaded packages"
	}
	if parent, _ := at.parent(); isOneOf(stateHomes, parent) && !strings.Contains(at.last(), ".") {
		return "a directory where one program keeps its own data"
	}
	return ""
}

// collapse decides whether a directory is granted whole, and says why.
func (g *grower) collapse(n *node, at place, fams []*family) string {
	if len(at.segs) == 0 && at.own() && g.WholeDirs {
		if at.root == tmp {
			return "the run's own temp directory"
		}
		return "the whole workspace"
	}
	if len(fams) == 0 || g.isCeiling(at) {
		return ""
	}
	entries := len(fams)
	if len(n.hits) > 0 {
		entries++ // whoever lists a directory may open anything in it
	}
	parent, _ := at.parent()
	switch {
	case g.write && strings.Contains(at.last(), "*"):
		return "a directory made for one run"
	case slices.Contains(tempWords, strings.TrimLeft(glob.Fold(at.last()), ".")):
		return "a directory for temporary files"
	case g.StateDirs && isOneOf(packageDirs, at):
		return "a store of downloaded packages"
	case !g.write && g.StateDirs && isPackage(at):
		return "one installed package"
	case g.write && g.StateDirs && isOneOf(stateHomes, parent):
		return "a directory where one program keeps its own data"
	case slices.ContainsFunc(fams, func(f *family) bool { return !f.leaf() && strings.Contains(f.pattern, "*") && !anchored(f.pattern) }):
		return "the directories in it have names that change"
	case g.write && !at.own() && (holdsPrograms(at.last()) || slices.ContainsFunc(fams, func(f *family) bool { return holdsPrograms(f.pattern) })):
		return "" // what is planted there runs later, outside the sandbox
	case g.Siblings > 0 && entries >= g.Siblings:
		return fmt.Sprintf("%d entries of it were used", entries)
	}
	return ""
}

func holdsPrograms(name string) bool { return name == "bin" || name == "sbin" }

// families groups the entries of a directory by the pattern that covers them.
func (g *grower) families(n *node, at place) []*family {
	beside := func(name string) bool { k := n.kids[glob.Fold(name)]; return k != nil && k.leaf() }
	bases := map[string]bool{}
	for _, k := range n.kids {
		if base, ok := companionOf(k.name, beside); ok && k.leaf() && (beside(base) || k.neverRenamed(base)) {
			bases[glob.Fold(base)] = true
		}
	}
	ceiling := g.isCeiling(at)
	groups := map[string]*family{}
	add := func(k *node, pattern, why string) {
		key := glob.Fold(pattern)
		f := groups[key]
		if f == nil {
			f = &family{pattern: pattern, why: why}
			groups[key] = f
		}
		f.pattern = min(f.pattern, pattern)
		f.members = append(f.members, k)
	}
	for _, key := range slices.Sorted(maps.Keys(n.kids)) {
		k := n.kids[key]
		pattern, why := g.name(k, at, bases, beside)
		if ceiling && pattern != k.name && strings.Contains(pattern, "*") && !anchored(pattern) && !isOneOf(machineDirs, at) && !g.onTheWay(at.child(k.name)) {
			g.unstable[at.child(k.name).String()] = true
			pattern, why = expressible(k.name), ""
		}
		add(k, pattern, why)
	}
	g.numbered(groups, ceiling)
	out := slices.Collect(maps.Values(groups))
	slices.SortFunc(out, func(a, b *family) int { return cmp.Compare(a.pattern, b.pattern) })
	return out
}

// name finds the pattern for one entry of a directory.
func (g *grower) name(k *node, at place, bases map[string]bool, beside func(string) bool) (pattern, why string) {
	name := k.name
	if isOneOf(machineDirs, at) {
		return "*", "the name differs between accounts"
	}
	if p, ok := g.holdsRunDir(name); ok {
		return p, "the name contains the path of the workspace"
	}
	if k.leaf() {
		base, ok := name, bases[glob.Fold(name)] || database.MatchString(name)
		if !ok {
			if base, ok = companionOf(name, beside); ok {
				ok = bases[glob.Fold(base)]
			}
		}
		if ok {
			base, _ = volatile(base)
			return strings.TrimSuffix(expressible(base), "*") + "*", "the file and the lock, backup, or temporary files beside it"
		}
	}
	if p, ok := volatile(name); ok {
		return expressible(p), "part of the name looks random"
	}
	if hashed(k) {
		return "*", "the names are parts of hashes"
	}
	return expressible(name), ""
}

// hashed recognizes the "3f" of "3f/786850e387..." and of "3f/78/6850e387...".
func hashed(n *node) bool {
	if !fanOut.MatchString(n.name) || n.leaf() {
		return false
	}
	for _, k := range n.kids {
		if p, ok := volatile(k.name); (!ok || anchored(p)) && !hashed(k) {
			return false
		}
	}
	return true
}

// numbered merges names that differ only in their numbers, if there are many
// of them or if every run had numbers of its own.
func (g *grower) numbered(groups map[string]*family, ceiling bool) {
	shapes := map[string][]string{}
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		if f := groups[key]; !strings.Contains(f.pattern, "*") && digitRun.MatchString(f.pattern) {
			shape := digitRun.ReplaceAllString(key, "*")
			shapes[shape] = append(shapes[shape], key)
		}
	}
	for _, keys := range shapes {
		if len(keys) < 2 || !(g.Siblings > 0 && len(keys) >= g.Siblings || g.onePerRun(groups, keys)) {
			continue
		}
		merged := &family{why: "names that differ only in their numbers"}
		for _, key := range keys {
			merged.members = append(merged.members, groups[key].members...)
		}
		merged.pattern = digitRun.ReplaceAllString(groups[keys[0]].pattern, "*")
		if ceiling && !anchored(merged.pattern) {
			continue
		}
		for _, key := range keys {
			delete(groups, key)
		}
		groups[glob.Fold(merged.pattern)] = merged
	}
}

func (g *grower) onePerRun(groups map[string]*family, keys []string) bool {
	seen := map[int]bool{}
	for _, key := range keys {
		mine := map[int]bool{}
		for _, m := range groups[key].members {
			for _, a := range m.all() {
				mine[a.run] = true
			}
		}
		for run := range mine {
			if seen[run] || len(mine) > 1 {
				return false
			}
			seen[run] = true
		}
	}
	return true
}

var punctuation = regexp.MustCompile(`[^A-Za-z0-9]`)

// holdsRunDir recognizes directory names made from the path of the workspace,
// as in ~/.claude/projects/-Users-dev-proj.
func (g *grower) holdsRunDir(name string) (string, bool) {
	flat := punctuation.ReplaceAllString(name, "-")
	for _, dir := range g.flatDirs {
		if i := strings.Index(flat, dir); i >= 0 {
			return expressible(name[:i]) + "*" + expressible(name[i+len(dir):]), true
		}
	}
	return "", false
}
