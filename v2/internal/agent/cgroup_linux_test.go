package agent

import (
	"os/exec"
	"testing"

	"github.com/yogzblr/imas/v2/internal/proctree"
)

// requireCgroup skips a test where no cgroup v2 can be made.
func requireCgroup(t *testing.T) {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	g, err := proctree.NewGroup(cmd.Process.Pid)
	if err != nil {
		t.Skip("no cgroup can be made here:", err)
	}
	g.Close()
}
