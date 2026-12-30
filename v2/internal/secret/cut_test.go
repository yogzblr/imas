package secret

import (
	"strings"
	"testing"
)

// However a text is cut, no part of a secret is left at the cut.
func TestCutLeavesNoPartOfASecret(t *testing.T) {
	var m Masker
	m.Add("SUPERSECRET-value", "abcabc")
	for _, text := range []string{
		"before SUPERSECRET-value after",
		"abcabcabcabc SUPERSECRET-valueSUPERSECRET-value",
		"x abcabcSUPERSECRET-value",
		"nothing to hide",
	} {
		for max := range len(text) + 2 {
			got := m.String(m.Head(text, max))
			for _, part := range []string{"SU", "ab"} {
				if strings.Contains(got, part) {
					t.Fatalf("Head(%q, %d) masks to %q", text, max, got)
				}
			}
		}
	}
	if got := m.Head("nothing to hide", 7); got != "nothing" {
		t.Errorf("got %q", got)
	}
	var nilm *Masker
	if got := nilm.TrimCut("x"); got != Mask {
		t.Errorf("nil masker: %q", got)
	}
}
