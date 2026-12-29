//go:build !windows

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

// procGroup is the child's process group. The child leads it, so killing the
// group kills everything that stayed in it.
type procGroup struct{ pid int }

func prepare(cmd *exec.Cmd, sw *userSwitch) *procGroup {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if sw != nil {
		// The child alone changes user, group and supplementary groups.
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: sw.uid, Gid: sw.gid, Groups: sw.groups}
	}
	return &procGroup{}
}

func (g *procGroup) attach(cmd *exec.Cmd) error { g.pid = cmd.Process.Pid; return nil }

func (g *procGroup) kill() {
	if g.pid > 0 {
		_ = syscall.Kill(-g.pid, syscall.SIGKILL)
	}
}

func (g *procGroup) close() {}

// resolveUser looks the account up. It returns nil when the job already runs
// as that account. An account that does not exist is invalid_user; one the
// agent may not become is user_switch_failed: the job never runs with other
// rights than it asked for.
func resolveUser(name string) (*userSwitch, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, &ExecError{Reason: ReasonInvalidUser, Err: fmt.Errorf("run_as: no such user")}
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil {
		return nil, &ExecError{Reason: ReasonInvalidUser, Err: fmt.Errorf("run_as: bad account record")}
	}
	if int(uid) == os.Geteuid() && int(gid) == os.Getegid() {
		return nil, nil
	}
	if os.Geteuid() != 0 {
		return nil, &ExecError{Reason: ReasonUserSwitchFailed, Err: fmt.Errorf("run_as: the agent is not root and cannot switch user")}
	}
	sw := &userSwitch{name: u.Username, home: u.HomeDir, uid: uint32(uid), gid: uint32(gid)}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, &ExecError{Reason: ReasonUserSwitchFailed, Err: fmt.Errorf("run_as: groups: %w", err)}
	}
	for _, s := range ids {
		if n, err := strconv.ParseUint(s, 10, 32); err == nil {
			sw.groups = append(sw.groups, uint32(n))
		}
	}
	return sw, nil
}

// giveDir hands the job directory to the account the job runs as.
func giveDir(dir string, sw *userSwitch) error {
	if sw == nil {
		return nil
	}
	return os.Chown(dir, int(sw.uid), int(sw.gid))
}
