package agent

import (
	"os/exec"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// An executor's Job Object carries the limits of the settings, read back from
// the operating system.
func TestExecutorJobObjectHasTheLimits(t *testing.T) {
	cmd := exec.Command("cmd", "/c", "ping -n 30 127.0.0.1 >nul")
	l := settings.Limits{JobMemoryBytes: 256 << 20, JobTasks: 40, JobCPUPercent: 50}
	g := prepare(cmd, nil, l)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if err := g.attach(cmd); err != nil {
		t.Fatal(err)
	}
	defer g.close()

	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	if err := windows.QueryInformationJobObject(g.job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil); err != nil {
		t.Fatal(err)
	}
	flags := info.BasicLimitInformation.LimitFlags
	if flags&windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE == 0 {
		t.Error("kill on close is gone")
	}
	if flags&windows.JOB_OBJECT_LIMIT_JOB_MEMORY == 0 || info.JobMemoryLimit != uintptr(l.JobMemoryBytes) {
		t.Errorf("memory: flags %#x limit %d", flags, info.JobMemoryLimit)
	}
	if flags&windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS == 0 || info.BasicLimitInformation.ActiveProcessLimit != 40 {
		t.Errorf("tasks: flags %#x limit %d", flags, info.BasicLimitInformation.ActiveProcessLimit)
	}
	var c cpuRateControl
	if err := windows.QueryInformationJobObject(g.job, windows.JobObjectCpuRateControlInformation,
		uintptr(unsafe.Pointer(&c)), uint32(unsafe.Sizeof(c)), nil); err != nil {
		t.Fatal(err)
	}
	want := uint32(50 * 100 / runtime.NumCPU())
	if c.ControlFlags&cpuRateEnable == 0 || c.ControlFlags&cpuRateHardCap == 0 || c.CPURate != max(1, want) {
		t.Errorf("cpu: %+v, want rate %d", c, want)
	}
}

// With no limits the job is what it was: kill on close only.
func TestExecutorJobObjectWithoutLimits(t *testing.T) {
	cmd := exec.Command("cmd", "/c", "ping -n 30 127.0.0.1 >nul")
	g := prepare(cmd, nil, settings.Limits{})
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if err := g.attach(cmd); err != nil {
		t.Fatal(err)
	}
	defer g.close()
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	if err := windows.QueryInformationJobObject(g.job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil); err != nil {
		t.Fatal(err)
	}
	if got := info.BasicLimitInformation.LimitFlags; got != windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE {
		t.Errorf("flags %#x", got)
	}
}
