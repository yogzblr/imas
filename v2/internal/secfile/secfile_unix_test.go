//go:build !windows

package secfile

import (
	"os"
	"path/filepath"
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
