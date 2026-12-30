package link

import (
	"slices"
	"strings"
)

// ParseTags reads a comma-separated list: lower case, sorted, no duplicates.
func ParseTags(s string) []string {
	var tags []string
	for part := range strings.SplitSeq(s, ",") {
		tag := strings.ToLower(strings.TrimSpace(part))
		if tag != "" {
			tags = append(tags, tag)
		}
	}
	slices.Sort(tags)
	return slices.Compact(tags)
}
