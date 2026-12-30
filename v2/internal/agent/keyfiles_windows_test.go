package agent

import (
	"os/exec"
	"testing"
)

func icacls(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %v: %v: %s", args, err, out)
	}
}

func restrictForTest(*testing.T, string) {}

// openToEveryone grants Everyone (S-1-1-0) reading and writing.
func openToEveryone(t *testing.T, path string) { icacls(t, path, "/grant", "*S-1-1-0:(R,W)") }
