package remote

import (
	"strings"
	"testing"

	"github.com/yogzblr/imas/v2/internal/secret"
)

func TestCapBufferCutsNoSecretInHalf(t *testing.T) {
	const value = "SUPERSECRET-0123456789"
	m := &secret.Masker{}
	m.Add(value)
	b := &capBuffer{}
	b.Write([]byte(strings.Repeat("x", maxOutput-10) + value))
	if got := m.String(b.text(m)); strings.Contains(got, "SUPE") {
		t.Errorf("tail of the capture: %q", got[len(got)-30:])
	}
	// The end of stderr is what an error quotes.
	if got := tail(m.String(strings.Repeat("x", 600)+value+strings.Repeat("y", 490)), 500); strings.Contains(got, "6789") {
		t.Errorf("tail = %q", got[:40])
	}
}
