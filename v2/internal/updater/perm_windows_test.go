package updater

import (
	"os/exec"
	"testing"
)

// openToEveryone grants Everyone (S-1-1-0) reading and writing.
func openToEveryone(t *testing.T, path string) {
	t.Helper()
	if out, err := exec.Command("icacls", path, "/grant", "*S-1-1-0:(R,W)").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v: %s", err, out)
	}
}
