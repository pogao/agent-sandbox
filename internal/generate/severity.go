package generate

import "strings"

// Severity says how much a rule deserves a second look.
type Severity string

const (
	Low    Severity = "low"
	Medium Severity = "medium"
	Broad  Severity = "broad"
)

// SeverityOf judges one entry of a policy section by its text. Lint judges what
// the finished policy opens.
func SeverityOf(section, pattern string) Severity {
	if section == "network.allow" {
		switch {
		case strings.HasPrefix(pattern, "*"):
			return Broad
		case strings.HasPrefix(pattern, "unix:"):
			pattern = strings.TrimPrefix(pattern, "unix:")
		default:
			return Low
		}
	}
	p := parsePlace(pattern)
	last := p.last()
	if last == "**" {
		dir, _ := p.parent()
		if isOneOf(ceilings, dir) {
			return Broad
		}
		if section == "filesystem.read" && isPackage(dir) {
			return Low // installed software holds nothing private
		}
	}
	switch {
	case p.own(), !strings.Contains(pattern, "*"):
		return Low
	case last != "**" && last != "*" && !strings.Contains(strings.Join(p.segs[:len(p.segs)-1], "/"), "*"):
		return Low // one file under a name that changes
	}
	return Medium
}
