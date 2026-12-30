package secfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func icacls(t *testing.T, args ...string) (string, error) {
	t.Helper()
	out, err := exec.Command("icacls", args...).CombinedOutput()
	return string(out), err
}

func grant(t *testing.T, path, what string) {
	t.Helper()
	if out, err := icacls(t, path, "/grant", "*S-1-1-0:"+what); err != nil {
		t.Fatalf("icacls: %v: %s", err, out)
	}
}

func newFile(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "key")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAccessLists(t *testing.T) {
	root := t.TempDir()
	if err := Private(newFile(t, filepath.Join(root, "ok"))); err != nil {
		t.Fatalf("a file in the temporary folder: %v", err)
	}
	for name, tc := range map[string]struct {
		on, what string
		private  bool
	}{
		"file readable":      {on: "file", what: "(R)", private: true},
		"file writable":      {on: "file", what: "(W)"},
		"folder add files":   {on: "parent", what: "(WD)"},
		"folder delete":      {on: "parent", what: "(DC)"},
		"grandparent delete": {on: "grandparent", what: "(DC)"},
	} {
		grand := filepath.Join(root, name)
		parent := filepath.Join(grand, "sub")
		p := newFile(t, parent)
		grant(t, map[string]string{"file": p, "parent": parent, "grandparent": grand}[tc.on], tc.what)
		check := Protected
		if tc.private {
			check = Private
		}
		if err := check(p); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
	// Reading a file that holds no key is fine.
	p := newFile(t, filepath.Join(root, "readable"))
	grant(t, p, "(R)")
	if err := Protected(p); err != nil {
		t.Errorf("readable CA: %v", err)
	}
}

func TestAnotherOwnerIsRefused(t *testing.T) {
	p := newFile(t, filepath.Join(t.TempDir(), "owned"))
	// The Users group; setting it needs an elevated process.
	if out, err := icacls(t, p, "/setowner", "*S-1-5-32-545"); err != nil {
		t.Skipf("cannot set an owner: %v: %s", err, out)
	}
	if err := Private(p); err == nil {
		t.Error("accepted")
	} else {
		t.Log(err)
	}
}
