package agent

import (
	"github.com/yogzblr/imas/v2/internal/proctree"
	"github.com/yogzblr/imas/v2/internal/settings"
)

// applyServiceLimits is called once at start. On Linux the service manager sets
// the service limits from the unit file, so this checks that they are there,
// and arranges the cgroup so that executors get limits of their own. It returns
// the names of the limits that are asked for and not in force.
func applyServiceLimits(l settings.Limits) (missing []string) {
	// Jobs get their own limits below the service's. Without this (not root,
	// or cgroup v1) job limits are applied as far as the kernel allows and
	// reported where not.
	_ = proctree.Delegate()
	return checkServiceLimits(l, proctree.ReadServiceLimits)
}

func checkServiceLimits(l settings.Limits, read func() (proctree.ServiceLimits, error)) (missing []string) {
	if l.ServiceMemoryBytes == 0 && l.ServiceTasks == 0 && l.ServiceCPUPercent == 0 {
		return nil
	}
	got, err := read()
	if err != nil {
		got = proctree.ServiceLimits{}
	}
	if l.ServiceMemoryBytes > 0 && got.MemoryBytes == 0 {
		missing = append(missing, "service_memory")
	}
	if l.ServiceTasks > 0 && got.Tasks == 0 {
		missing = append(missing, "service_tasks")
	}
	if l.ServiceCPUPercent > 0 && got.CPUPercent == 0 {
		missing = append(missing, "service_cpu")
	}
	return missing
}
