//go:build !windows

package localact

import (
	"os/exec"
	"syscall"

	"github.com/yogzblr/imas/v2/internal/proctree"
)

// own gives the command its own process group, and kills the whole group when
// the context ends, so grandchildren do not outlive the step.
func own(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		// What left the group can only be found while the command is its
		// parent. The executor kills the rest when the job ends.
		proctree.KillBelow(cmd.Process.Pid)
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

func killTree(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
