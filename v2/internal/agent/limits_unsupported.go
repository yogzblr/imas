//go:build !linux && !windows

package agent

import "github.com/yogzblr/imas/v2/internal/settings"

func applyServiceLimitsOS(l settings.Limits) (missing []string) {
	if l.ServiceMemoryBytes > 0 {
		missing = append(missing, "service_memory")
	}
	if l.ServiceTasks > 0 {
		missing = append(missing, "service_tasks")
	}
	if l.ServiceCPUPercent > 0 {
		missing = append(missing, "service_cpu")
	}
	return missing
}
