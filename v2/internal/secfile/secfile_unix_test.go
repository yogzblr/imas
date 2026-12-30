//go:build !windows

package secfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func file(t *testing.T, path string, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func dir(t *testing.T, path string, mode os.FileMode) string {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestModes(t *testing.T) {
	root := t.TempDir()
	if err := Private(file(t, filepath.Join(root, "key"), 0o600)); err != nil {
		t.Errorf("a private file: %v", err)
	}
	if err := Protected(file(t, filepath.Join(root, "ca"), 0o644)); err != nil {
		t.Errorf("a readable CA: %v", err)
	}
	if Private(file(t, filepath.Join(root, "readable"), 0o640)) == nil {
		t.Error("a key others can read was accepted")
	}
	if Protected(file(t, filepath.Join(root, "writable"), 0o664)) == nil {
		t.Error("a CA others can write was accepted")
	}
}

func TestParentFolders(t *testing.T) {
	root := t.TempDir()
	for name, mode := range map[string]os.FileMode{"group": 0o770, "world": 0o777} {
		parent := dir(t, filepath.Join(root, name), mode)
		if err := Private(file(t, filepath.Join(parent, "key"), 0o600)); err == nil || !strings.Contains(err.Error(), "folder") {
			t.Errorf("%s writable parent: %v", name, err)
		}
		// Further up too, and through a link from a good folder.
		inner := dir(t, filepath.Join(parent, "inner"), 0o700)
		key := file(t, filepath.Join(inner, "key"), 0o600)
		if Private(key) == nil {
			t.Errorf("%s writable grandparent accepted", name)
		}
		link := filepath.Join(root, "link-"+name)
		if err := os.Symlink(key, link); err != nil {
			t.Fatal(err)
		}
		if Private(link) == nil {
			t.Errorf("link into a %s writable folder accepted", name)
		}
	}
	// In a sticky folder nobody can replace what is not theirs.
	sticky := dir(t, filepath.Join(root, "sticky"), 0o777|os.ModeSticky)
	if err := Private(file(t, filepath.Join(sticky, "key"), 0o600)); err != nil {
		t.Errorf("sticky folder: %v", err)
	}
}

func TestOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing an owner needs root")
	}
	root := t.TempDir()
	key := file(t, filepath.Join(root, "key"), 0o600)
	if err := os.Chown(key, 65534, 65534); err != nil {
		t.Skip(err)
	}
	if Private(key) == nil {
		t.Error("a file of another user was accepted")
	}
	theirs := dir(t, filepath.Join(root, "theirs"), 0o755)
	inside := file(t, filepath.Join(theirs, "key"), 0o600)
	if err := os.Chown(theirs, 65534, 65534); err != nil {
		t.Skip(err)
	}
	if Private(inside) == nil {
		t.Error("a file in another user's folder was accepted")
	}
}
