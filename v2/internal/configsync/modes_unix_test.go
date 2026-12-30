//go:build !windows

package configsync

import (
	"os"
	"path/filepath"
	"testing"
)

// The file that {main} stands for is not written through a link planted there.
func TestMainFileIsNotWrittenThroughALink(t *testing.T) {
	e := newEnv(t)
	c := e.cfg.Collectors["fluent-bit"]
	c.Validate.Command = []string{c.Validate.Command[0], "helper", "validate-main", "{main}"}
	e.cfg.Collectors["fluent-bit"] = c
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("precious\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, stagingDir(e.fb)+".main"); err != nil {
		t.Fatal(err)
	}
	e.srv.serve(e.set(1, nil, []Source{src("fluent-bit", "010-a.conf", "x\n", 1)}))
	if _, err := e.once(e.syncer()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "precious\n" {
		t.Errorf("the link's target now holds %q", got)
	}
	if got := readDir(t, e.fb)["010-a.conf"]; got != "x\n" {
		t.Errorf("not applied: %q", got)
	}
}

// Applying a set keeps the permissions the directory and its files were given.
func TestApplyKeepsPermissions(t *testing.T) {
	e := newEnv(t)
	s := e.syncer()
	apply := func(n int64, files ...Source) {
		t.Helper()
		e.srv.serve(e.set(n, nil, files))
		if _, err := e.once(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(e.fb, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(e.fb, 0o700); err != nil {
		t.Fatal(err)
	}
	apply(1, src("fluent-bit", "010-a.conf", "one\n", 1))
	mode := func(p string) os.FileMode {
		t.Helper()
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	a, b := filepath.Join(e.fb, "010-a.conf"), filepath.Join(e.fb, "020-b.conf")
	if mode(e.fb) != 0o700 || mode(a) != 0o600 {
		t.Errorf("in a private directory: %v %v", mode(e.fb), mode(a))
	}
	os.Chmod(e.fb, 0o750)
	os.Chmod(a, 0o400)
	apply(2, src("fluent-bit", "010-a.conf", "two\n", 2), src("fluent-bit", "020-b.conf", "b\n", 1))
	if mode(e.fb) != 0o750 || mode(a) != 0o400 || mode(b) != 0o640 {
		t.Errorf("directory %v, kept file %v, new file %v", mode(e.fb), mode(a), mode(b))
	}
}
