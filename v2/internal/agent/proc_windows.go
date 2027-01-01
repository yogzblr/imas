package agent

import (
	"fmt"
	"os/exec"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// procGroup is a Job Object with kill-on-close. The child is assigned to it
// before it is sent its request, so everything it starts belongs to the job.
type procGroup struct {
	job    windows.Handle
	limits settings.Limits
}

func prepare(cmd *exec.Cmd, _ *userSwitch, l settings.Limits) *procGroup {
	return &procGroup{limits: l}
}

// cpuRateControl is JOBOBJECT_CPU_RATE_CONTROL_INFORMATION.
type cpuRateControl struct {
	ControlFlags uint32
	CPURate      uint32 // in hundredths of a percent of all processors
}

const (
	cpuRateEnable  = 0x1
	cpuRateHardCap = 0x4
)

// limitJob sets the limits on job and returns the names of those that could
// not be set. Memory is the job's total, not a process's. The CPU share is of
// one processor, as on Linux, and is turned into a share of the machine.
func limitJob(job windows.Handle, memory int64, tasks, cpuPercent int) (missing []string, err error) {
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if memory > 0 {
		info.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_JOB_MEMORY
		info.JobMemoryLimit = uintptr(memory)
	}
	if tasks > 0 {
		info.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
		info.BasicLimitInformation.ActiveProcessLimit = uint32(tasks)
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		// Without the limits the kill-on-close alone must still work.
		plain := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
		plain.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		if _, err2 := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&plain)), uint32(unsafe.Sizeof(plain))); err2 != nil {
			return nil, err2
		}
		if memory > 0 {
			missing = append(missing, "memory")
		}
		if tasks > 0 {
			missing = append(missing, "tasks")
		}
	}
	if cpuPercent > 0 {
		rate := uint32(cpuPercent * 100 / runtime.NumCPU())
		rate = max(1, min(rate, 10000))
		c := cpuRateControl{ControlFlags: cpuRateEnable | cpuRateHardCap, CPURate: rate}
		if _, err := windows.SetInformationJobObject(job, windows.JobObjectCpuRateControlInformation,
			uintptr(unsafe.Pointer(&c)), uint32(unsafe.Sizeof(c))); err != nil {
			missing = append(missing, "cpu")
		}
	}
	return missing, nil
}

// LimitService puts this process, and so everything it starts, in a Job Object
// with the service limits. It returns the names of the limits that could not
// be set. The Job Object stays for the life of the process.
func LimitService(l settings.Limits) (missing []string, err error) {
	if l.ServiceMemoryBytes == 0 && l.ServiceTasks == 0 && l.ServiceCPUPercent == 0 {
		return nil, nil
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return []string{"service_memory", "service_tasks", "service_cpu"}, err
	}
	miss, err := limitJob(job, l.ServiceMemoryBytes, l.ServiceTasks, l.ServiceCPUPercent)
	if err != nil {
		windows.CloseHandle(job)
		return []string{"service_memory", "service_tasks", "service_cpu"}, err
	}
	// Not closed: the job lives as long as this process.
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		windows.CloseHandle(job)
		return []string{"service_memory", "service_tasks", "service_cpu"}, err
	}
	for _, m := range miss {
		missing = append(missing, "service_"+m)
	}
	return missing, nil
}

func (g *procGroup) attach(cmd *exec.Cmd) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	miss, err := limitJob(job, g.limits.JobMemoryBytes, g.limits.JobTasks, g.limits.JobCPUPercent)
	if err != nil {
		windows.CloseHandle(job)
		return err
	}
	if len(miss) > 0 {
		names := make([]string, len(miss))
		for i, m := range miss {
			names[i] = "job_" + m
		}
		unapplied(names...)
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

// resolveUser: run_as stays refused on Windows.
func resolveUser(string) (*userSwitch, error) {
	return nil, &ExecError{Reason: ReasonUserSwitchFailed, Err: fmt.Errorf("run_as is not supported on Windows")}
}

func giveDir(string, *userSwitch) error { return nil }

// applyServiceLimitsOS puts the service in a Job Object.
func applyServiceLimitsOS(l settings.Limits) []string {
	missing, _ := LimitService(l)
	return missing
}
