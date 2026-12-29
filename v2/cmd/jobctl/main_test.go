package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
)

func ctl(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(args, &out)
	return out.String(), err
}

func must(t *testing.T, args ...string) string {
	t.Helper()
	out, err := ctl(t, args...)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return out
}

// Every example spec passes its schema and seals.
func TestExamplesAreValid(t *testing.T) {
	dir := t.TempDir()
	must(t, "init", "-dir", dir)
	ex := filepath.Join(dir, "examples")
	must(t, "examples", "-dir", ex)
	if _, err := ctl(t, "examples", "-dir", ex); err == nil {
		t.Fatal("examples overwrote files")
	}
	specs, err := filepath.Glob(filepath.Join(ex, "*.yaml"))
	if err != nil || len(specs) < 10 {
		t.Fatalf("%v %v", specs, err)
	}
	for _, s := range specs {
		must(t, "job", "-backend", filepath.Join(dir, "backend.json"), "-spec", s, "-out", filepath.Join(dir, "job.json"))
	}
	if out := must(t, "inspect", filepath.Join(ex, "appdeploy")); !strings.Contains(out, "install: install.yaml (default)") {
		t.Fatal(out)
	}
}

func TestInitNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	must(t, "init", "-dir", dir)
	if _, err := ctl(t, "init", "-dir", dir); err == nil {
		t.Fatal("overwrote keys")
	}
	if _, err := ctl(t, "init", "-dir", t.TempDir(), "-tenant", "a/b"); err == nil {
		t.Fatal("accepted a tenant with a slash")
	}
}

func TestBundleIsReproducibleAndRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := buildBundle(dir); err == nil {
		t.Fatal("packed without a manifest")
	}
	for name, data := range map[string]string{"manifest.yaml": "name: a\n", "b.txt": "b"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a, sha, err := buildBundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, again, _ := buildBundle(dir); again != sha {
		t.Fatal("not reproducible")
	}
	zr, err := gzip.NewReader(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tr := tar.NewReader(zr); ; {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
	if !slices.Equal(names, []string{"b.txt", "manifest.yaml"}) {
		t.Fatal(names)
	}
	if err := os.Symlink("b.txt", filepath.Join(dir, "link")); err != nil {
		t.Fatalf("cannot make a symlink (on Windows this needs the privilege): %v", err)
	}
	if _, _, err := buildBundle(dir); err == nil {
		t.Fatal("packed a symlink")
	}
}

func TestSecrets(t *testing.T) {
	dir := t.TempDir()
	file := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	w, err := age.Encrypt(&enc, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, "from-age\n")
	w.Close()
	idFile := file("id.txt", []byte(id.String()+"\n"))

	s := spec{}
	if err := addSecrets(&s, []string{"a=@" + file("plain", []byte("from-file\n")), "b=@" + file("enc.age", enc.Bytes())}, []string{idFile}); err != nil {
		t.Fatal(err)
	}
	got := s.Payload["secrets"].(map[string]any)
	if got["a"] != "from-file" || got["b"] != "from-age" {
		t.Fatal(got)
	}
	for name, arg := range map[string]string{
		"literal value":     "c=hunter2",
		"age, no identity":  "c=@" + filepath.Join(dir, "enc.age"),
		"broken sops":       "c=@" + file("x.yaml", []byte("k: ENC[AES256_GCM,data:x]\nsops:\n  mac: x\n")),
		"sops, no metadata": "c=@" + file("y.yaml", []byte("k: ENC[AES256_GCM,data:x]\n")),
	} {
		s := spec{}
		err := addSecrets(&s, []string{arg}, nil)
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
