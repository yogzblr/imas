//go:build !windows

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"sync"
	"syscall"

	"github.com/yogzblr/imas/v2/internal/proctree"
	"github.com/yogzblr/imas/v2/internal/settings"
)

// procGroup is what holds the child's processes: its process group and, where
// one can be made, a cgroup, which a process that calls setsid stays in.
type procGroup struct {
	pid    int
	cgroup *proctree.Group
	limits proctree.Limits
}

var noCgroup sync.Once

func prepare(cmd *exec.Cmd, sw *userSwitch, l settings.Limits) *procGroup {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if sw != nil {
		// The child alone changes user, group and supplementary groups.
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: sw.uid, Gid: sw.gid, Groups: sw.groups}
	}
	return &procGroup{limits: proctree.Limits{MemoryBytes: l.JobMemoryBytes, Tasks: l.JobTasks, CPUPercent: l.JobCPUPercent}}
}

func (g *procGroup) attach(cmd *exec.Cmd) error {
	g.pid = cmd.Process.Pid
	if !useCgroups {
		return nil
	}
	cg, applied, err := proctree.NewGroupLimited(g.pid, g.limits)
	if err != nil {
		noCgroup.Do(func() {
			fmt.Fprintln(os.Stderr, "agent: no cgroup for jobs, processes are followed through /proc instead:", err)
		})
		applied = proctree.Applied{}
	}
	g.cgroup = cg
	if missing := applied.Missing(g.limits); len(missing) > 0 {
		unapplied(missing...)
	}
	return nil
}

// killRunning kills the whole tree of a child that has not been waited for,
// while its processes can still be found under it.
func (g *procGroup) killRunning() {
	if g.pid > 0 {
		proctree.KillBelow(g.pid)
	}
	g.kill()
}

// kill kills what is left of the group and the cgroup.
func (g *procGroup) kill() {
	if g.pid > 0 {
		_ = syscall.Kill(-g.pid, syscall.SIGKILL)
	}
	g.cgroup.Kill()
}

func (g *procGroup) close() { g.cgroup.Close() }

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
