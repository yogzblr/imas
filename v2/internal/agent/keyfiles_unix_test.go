//go:build !windows

package agent

import (
	"os"
	"testing"
)

func restrictForTest(*testing.T, string) {}

func openToEveryone(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
}
