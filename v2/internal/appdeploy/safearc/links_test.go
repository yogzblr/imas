package safearc

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// entry is a link "name>target", a directory "name/", or else a file.
func entryParts(e string) (name, target string) {
	if n, t, ok := strings.Cut(e, ">"); ok {
		return n, t
	}
	return e, ""
}

func tarGzOf(t *testing.T, entries ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		name, target := entryParts(e)
		h := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644}
		switch {
		case target != "":
			h.Typeflag, h.Linkname = tar.TypeSymlink, target
		case strings.HasSuffix(name, "/"):
			h.Typeflag, h.Mode = tar.TypeDir, 0o755
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	zw.Close()
	return b.Bytes()
}

func zipOf(t *testing.T, entries ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, e := range entries {
		name, target := entryParts(e)
		h := &zip.FileHeader{Name: name}
		if target != "" {
			h.SetMode(0o777 | fs.ModeSymlink)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(target))
	}
	zw.Close()
	return b.Bytes()
}

// assertContained fails if anything under dest leads out of it.
func assertContained(t *testing.T, dest string) {
	t.Helper()
	real, err := filepath.EvalSymlinks(dest)
	if err != nil {
		t.Fatal(err)
	}
	filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type()&fs.ModeSymlink != 0 {
			to, err := filepath.EvalSymlinks(p)
			if err == nil && to != real && !strings.HasPrefix(to, real+string(filepath.Separator)) {
				t.Errorf("%s leads to %s, outside %s", p, to, real)
			}
		}
		return nil
	})
}

func needSymlinks(t *testing.T) {
	t.Helper()
	if err := os.Symlink("x", filepath.Join(t.TempDir(), "l")); err != nil {
		t.Skip("cannot make symbolic links here:", err)
	}
}

func TestLinkChainsStayInside(t *testing.T) {
	needSymlinks(t)
	for name, archives := range map[string][][]string{
		"chain":               {{"a>.", "up1>a/.."}},
		"two levels":          {{"a>.", "up1>a/..", "up2>up1/.."}},
		"through a directory": {{"d/", "d/up>..", "out>d/up/.."}},
		"target made later":   {{"out>d/up/..", "d/", "d/up>.."}},
		"name through a link": {{"a>.", "a/up>.."}},
		"deep name":           {{"d/", "d/e/", "d/e/a>../..", "d/e/a/up>.."}},
		"loop":                {{"x>y", "y>x"}},
		"second archive":      {{"out>x/.."}, {"x>."}},
	} {
		for format, build := range map[string]func(*testing.T, ...string) []byte{TarGz: tarGzOf, Zip: zipOf} {
			t.Run(name+" "+format, func(t *testing.T) {
				dest := filepath.Join(t.TempDir(), "srv", "app")
				if err := os.MkdirAll(dest, 0o755); err != nil {
					t.Fatal(err)
				}
				var err error
				for _, entries := range archives {
					if err = Extract(build(t, entries...), format, dest, Options{InternalSymlinks: true}); err != nil {
						break
					}
					assertContained(t, dest)
				}
				if name != "loop" && !errors.Is(err, ErrUnsafe) {
					t.Errorf("err = %v, want a refusal", err)
				}
				assertContained(t, dest)
			})
		}
	}
}

// Release archives hold links that stay inside; they keep working, also when
// the destination is itself reached through a link or already holds a link
// that someone else pointed elsewhere.
func TestInternalLinksStillExtract(t *testing.T) {
	needSymlinks(t)
	top := t.TempDir()
	real := filepath.Join(top, "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(top, "dest")
	if err := os.Symlink(real, dest); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(top, filepath.Join(real, "admins-own")); err != nil {
		t.Fatal(err)
	}
	err := Extract(tarGzOf(t, "releases/v1/bin/", "releases/v1/bin/app", "current>releases/v1",
		"releases/v1/lib/", "releases/v1/lib/x.so.1", "releases/v1/lib/x.so>x.so.1",
		"releases/v1/bin/lib>../lib", "run>current/bin/app", "later>v2/app"),
		TarGz, dest, Options{InternalSymlinks: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "run")); err != nil {
		t.Fatal(err)
	}
}
