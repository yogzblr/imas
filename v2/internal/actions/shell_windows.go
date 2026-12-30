package actions

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// epilogue makes PowerShell exit with the real exit code of a native command
// or 1 after a failed statement, as -File would.
const epilogue = "\nif ($LASTEXITCODE) { exit $LASTEXITCODE } elseif (-not $?) { exit 1 }"

func command(a shellArgs) (*exec.Cmd, error) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	switch a.Shell {
	case "", "powershell":
		exe := root + `\System32\WindowsPowerShell\v1.0\powershell.exe`
		return exec.Command(exe, "-NoProfile", "-NonInteractive", "-Command", a.Command+epilogue), nil
	case "cmd":
		exe := root + `\System32\cmd.exe`
		cmd := exec.Command(exe)
		// The command line is passed as it is: Go's quoting would mangle it.
		cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + exe + `" /d /s /c "` + a.Command + `"`}
		return cmd, nil
	}
	return nil, fmt.Errorf("unknown shell %q", a.Shell)
}

// tree is a Job Object with kill-on-close around the command.
type tree struct{ job windows.Handle }

func prepare(cmd *exec.Cmd) *tree { return &tree{} }

func (t *tree) attach(cmd *exec.Cmd) error {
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
	t.job = job
	return nil
}

// killRunning is kill: the Job Object holds every process the command started.
func (t *tree) killRunning() { t.kill() }

func (t *tree) kill() {
	if t.job != 0 {
		_ = windows.TerminateJobObject(t.job, 1)
	}
}

func (t *tree) close() {
	if t.job != 0 {
		windows.CloseHandle(t.job)
		t.job = 0
	}
}
