package link

import (
	"slices"
	"testing"
)

func TestParseTags(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"go", []string{"go"}},
		{" Go , tools,go,,", []string{"go", "tools"}},
		{"b,a,B,A", []string{"a", "b"}},
	}
	for _, c := range cases {
		if got := ParseTags(c.in); !slices.Equal(got, c.want) {
			t.Errorf("ParseTags(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}
