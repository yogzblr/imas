package agent

import (
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// procGroup is a Job Object with kill-on-close. The child is assigned to it
// before it is sent its request, so everything it starts belongs to the job.
type procGroup struct{ job windows.Handle }

func prepare(cmd *exec.Cmd, sw *userSwitch) *procGroup {
	if w := winOf(sw); w != nil {
		// The child is created with the account's own token (CreateProcessAsUser),
		// so nothing of the agent's rights is inherited.
		cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(w.token)}
	}
	return &procGroup{}
}

func (g *procGroup) attach(cmd *exec.Cmd) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return err
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		windows.CloseHandle(job)
		return err
	}
	defer windows.CloseHandle(proc)
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		windows.CloseHandle(job)
		return err
	}
	g.job = job
	return nil
}

// killRunning is kill: the Job Object holds every process the child started.
func (g *procGroup) killRunning() { g.kill() }

func (g *procGroup) kill() {
	if g.job != 0 {
		_ = windows.TerminateJobObject(g.job, 1)
	}
}

func (g *procGroup) close() {
	if g.job != 0 {
		windows.CloseHandle(g.job) // kill-on-close
		g.job = 0
	}
}
