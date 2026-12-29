package safearc

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type entry struct {
	name, body, link string
	typ              byte
	mode             int64
}

func mkTarGz(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: mode, Linkname: e.link}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractRefusals(t *testing.T) {
	cases := map[string][]entry{
		"dotdot":         {{name: "../evil", body: "x"}},
		"nested dotdot":  {{name: "a/../../evil", body: "x"}},
		"absolute":       {{name: "/etc/evil", body: "x"}},
		"backslash":      {{name: `a\..\evil`, body: "x"}},
		"drive":          {{name: `C:evil`, body: "x"}},
		"symlink":        {{name: "l", typ: tar.TypeSymlink, link: "ok"}},
		"hardlink":       {{name: "a", body: "x"}, {name: "h", typ: tar.TypeLink, link: "a"}},
		"fifo":           {{name: "f", typ: tar.TypeFifo}},
		"duplicate":      {{name: "a", body: "1"}, {name: "a", body: "2"}},
		"case duplicate": {{name: "a", body: "1"}, {name: "A", body: "2"}},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dest := filepath.Join(parent, "d")
			if err := os.Mkdir(dest, 0o755); err != nil {
				t.Fatal(err)
			}
			err := Extract(mkTarGz(t, entries...), TarGz, dest, Options{})
			if err == nil {
				t.Fatal("extracted")
			}
			if _, serr := os.Stat(filepath.Join(parent, "evil")); serr == nil {
				t.Fatal("wrote outside the destination")
			}
		})
	}
}

func TestExtractWorks(t *testing.T) {
	dest := t.TempDir()
	data := mkTarGz(t,
		entry{name: "d/", typ: tar.TypeDir},
		entry{name: "d/a.txt", body: "hello"},
		entry{name: "run.sh", body: "#!/bin/sh", mode: 0o755},
		entry{name: "./b.txt", body: "b"},
	)
	if err := Extract(data, TarGz, dest, Options{}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "d", "a.txt"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("a.txt = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "b.txt")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(filepath.Join(dest, "run.sh"))
		if info.Mode().Perm()&0o100 == 0 {
			t.Fatal("run.sh lost its executable bit")
		}
	}
}

func TestInternalSymlinks(t *testing.T) {
	opt := Options{InternalSymlinks: true}
	// Refused before any link is made, so these run on every system.
	for name, entries := range map[string][]entry{
		"escape":   {{name: "l", typ: tar.TypeSymlink, link: "../out"}},
		"absolute": {{name: "l", typ: tar.TypeSymlink, link: "/etc"}},
		"drive":    {{name: "l", typ: tar.TypeSymlink, link: `C:\Windows`}},
		"nested":   {{name: "a/l", typ: tar.TypeSymlink, link: "../../out"}},
	} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			d := filepath.Join(parent, "d")
			_ = os.Mkdir(d, 0o755)
			if err := Extract(mkTarGz(t, entries...), TarGz, d, opt); !errors.Is(err, ErrUnsafe) {
				t.Fatalf("extracted, or failed for another reason: %v", err)
			}
		})
	}
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege on Windows runners; the refusals above ran")
	}
	dest := t.TempDir()
	ok := mkTarGz(t, entry{name: "a/x", body: "1"}, entry{name: "a/l", typ: tar.TypeSymlink, link: "x"})
	if err := Extract(ok, TarGz, dest, opt); err != nil {
		t.Fatal(err)
	}
	// A file written through a link that points inside stays inside.
	parent := t.TempDir()
	d := filepath.Join(parent, "d")
	_ = os.Mkdir(d, 0o755)
	through := mkTarGz(t, entry{name: "l", typ: tar.TypeSymlink, link: "a/.."}, entry{name: "l/evil", body: "x"})
	_ = Extract(through, TarGz, d, opt)
	if _, err := os.Stat(filepath.Join(parent, "evil")); err == nil {
		t.Fatal("wrote outside")
	}
}

func TestZip(t *testing.T) {
	build := func(name string) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte("x"))
		_ = zw.Close()
		return buf.Bytes()
	}
	parent := t.TempDir()
	d := filepath.Join(parent, "d")
	_ = os.Mkdir(d, 0o755)
	if err := Extract(build("../evil"), Zip, d, Options{}); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("zip-slip: %v", err)
	}
	if err := Extract(build("ok/f"), Zip, d, Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d, "ok", "f")); err != nil {
		t.Fatal(err)
	}
}

func TestLimits(t *testing.T) {
	d := t.TempDir()
	data := mkTarGz(t, entry{name: "big", body: string(make([]byte, 100))})
	if err := Extract(data, TarGz, d, Options{Limits: Limits{MaxBytes: 10}}); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("size: %v", err)
	}
	d = t.TempDir()
	data = mkTarGz(t, entry{name: "a"}, entry{name: "b"})
	if err := Extract(data, TarGz, d, Options{Limits: Limits{MaxFiles: 1}}); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("count: %v", err)
	}
}
