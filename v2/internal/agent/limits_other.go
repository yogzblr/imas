//go:build !linux

package agent

import "github.com/yogzblr/imas/v2/internal/settings"

// applyServiceLimits: the service manager of this system does not limit the
// service, so the agent names every limit it was asked for and cannot set.
func applyServiceLimits(l settings.Limits) (missing []string) {
	return applyServiceLimitsOS(l)
}
