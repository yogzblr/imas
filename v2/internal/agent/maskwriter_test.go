package agent

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yogzblr/imas/v2/internal/secret"
)

// A secret that a pipe delivers in two pieces is still masked; what has no
// line end yet is written by Close.
func TestMaskWriterFindsASecretSplitAcrossWrites(t *testing.T) {
	var m secret.Masker
	m.Add("s3cret-value", "bob:s3cret-value")
	var out bytes.Buffer
	w := newMaskWriter(&out, &m)
	for _, part := range []string{"proxy http://bob:s3c", "ret-value@h:3128\nsecond s3cr", "et-value line\nno newline s3cret-", "value"} {
		if _, err := w.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Contains(got, "s3cret") {
		t.Fatalf("leaked: %q", got)
	}
	if !strings.Contains(got, "http://***@h:3128\n") || !strings.Contains(got, "no newline ***") {
		t.Fatalf("got %q", got)
	}
}

func TestMaskWriterPassesLongLinesOnInPieces(t *testing.T) {
	var out bytes.Buffer
	w := newMaskWriter(&out, &secret.Masker{})
	long := strings.Repeat("a", 3*maxLine)
	_, _ = w.Write([]byte(long))
	_ = w.Close()
	if out.String() != long {
		t.Fatalf("lost text: %d of %d", out.Len(), len(long))
	}
}

func TestNoMaskerInContextMasksNothingRatherThanEverything(t *testing.T) {
	var out bytes.Buffer
	w := newMaskWriter(&out, maskFrom(t.Context()))
	_, _ = w.Write([]byte("hello\n"))
	if out.String() != "hello\n" {
		t.Fatalf("%q", out.String())
	}
}
