//go:build !windows

package updater

import (
	"os"
	"testing"
)

func openToEveryone(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
}
