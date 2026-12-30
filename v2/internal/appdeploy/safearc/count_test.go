package safearc

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func tarOf(t *testing.T, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, n := range names {
		h := &tar.Header{Name: n, Mode: 0o644, Format: tar.FormatPAX}
		if strings.HasSuffix(n, "/") {
			h.Typeflag, h.Mode = tar.TypeDir, 0o755
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

// The directories a name implies count against the limit.
func TestParentDirectoriesAreCounted(t *testing.T) {
	dest := t.TempDir()
	err := Extract(tarOf(t, "x"+strings.Repeat("/d", 1000)+"/f"), TarGz, dest, Options{Limits: Limits{MaxFiles: 5}})
	if !errors.Is(err, ErrUnsafe) {
		t.Errorf("err = %v", err)
	}
	n := 0
	filepath.WalkDir(dest, func(string, fs.DirEntry, error) error { n++; return nil })
	if n > 6 {
		t.Errorf("%d entries made with a limit of 5", n)
	}
	// Each directory counts once, listed or not.
	if err := Extract(tarOf(t, "a/b/f", "a/", "a/b/", "a/b/g"), TarGz, t.TempDir(), Options{Limits: Limits{MaxFiles: 4}}); err != nil {
		t.Errorf("four inodes, limit four: %v", err)
	}
}
