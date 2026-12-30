package glob

import "testing"

// Adversarial review of U0. Each test fails today and states what should hold.

// A "*" in a base directory is a literal character, but Covers compares the
// joined text, where it looks like a wildcard.
func TestReviewCoversTellsLiteralStarFromWildcard(t *testing.T) {
	p, err := Under("/w/a*b", "/**")
	if err != nil {
		t.Fatal(err)
	}
	q := mustParse(t, "/w/a*b/**")
	const path = "/w/aXb/x"
	if !q.Match(path) || p.Match(path) {
		t.Fatal("setup: only the wildcard pattern should match")
	}
	if p.Covers(q) {
		t.Errorf("the literal directory %q is said to cover the wildcard %q, which also matches %s", p, q, path)
	}
}

// Measured with sandbox-exec on macOS 27.2: a rule for "aΣ" denies the file
// "aς", a rule for "bSS" denies the directory "bß", and a rule for ".ssh"
// denies creating ".ſſh". The kernel case-folds; Fold only lowercases.
func TestReviewFoldAgreesWithKernelCaseFolding(t *testing.T) {
	for _, tt := range [][2]string{
		{"/w/a\u03a3", "/w/a\u03c2"}, // capital sigma, final sigma
		{"/w/bSS", "/w/b\u00df"},     // sharp s
		{"/w/.ssh", "/w/.\u017f\u017fh"},
	} {
		if !mustParse(t, tt[0]).Match(tt[1]) {
			t.Errorf("%q does not match %q, but the kernel treats them as the same name", tt[0], tt[1])
		}
	}
}
