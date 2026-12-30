//go:build !windows

package actions

import (
	"errors"
	"os/exec"
	"syscall"

	"github.com/yogzblr/imas/v2/internal/proctree"
)

func command(a shellArgs) (*exec.Cmd, error) {
	if a.Shell != "" {
		return nil, errors.New("the shell option is for Windows only")
	}
	return exec.Command("/bin/sh", "-c", a.Command), nil
}

// process tree: the command leads its own group, so killing the group kills
// what it started.
type tree struct{ pid int }

func prepare(cmd *exec.Cmd) *tree {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return &tree{}
}

func (t *tree) attach(cmd *exec.Cmd) error { t.pid = cmd.Process.Pid; return nil }

// killRunning also kills what left the group, which can only be found while
// the command is its parent.
func (t *tree) killRunning() {
	if t.pid > 0 {
		proctree.KillBelow(t.pid)
	}
	t.kill()
}

func (t *tree) kill() {
	if t.pid > 0 {
		_ = syscall.Kill(-t.pid, syscall.SIGKILL)
	}
}

func (t *tree) close() {}
