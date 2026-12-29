//go:build windows

package localact

import (
	"os/exec"
	"strconv"
	"syscall"
)

// own starts the command in a new process group, and ends the whole tree with
// taskkill when the context ends. The agent's Job Object (stream A) is the
// backstop that ends everything if the agent itself dies.
func own(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	cmd.Cancel = func() error {
		killTree(cmd)
		return cmd.Process.Kill()
	}
}

func killTree(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
	}
}
