//go:build !linux

package proctree

// Limits are the resource limits of one group. They are applied on Linux only
// here; Windows uses a Job Object (internal/agent).
type Limits struct {
	MemoryBytes int64
	Tasks       int
	CPUPercent  int
}

// Applied says which limits were set; none are here.
type Applied struct{ Memory, Tasks, CPU bool }

// Missing names the limits that were asked for and not applied.
func (Applied) Missing(Limits) []string { return nil }

// NewGroupLimited always fails here.
func NewGroupLimited(int, Limits) (*Group, Applied, error) {
	return nil, Applied{}, errNoCgroups
}

// Delegate does nothing here.
func Delegate() error { return errNoCgroups }

// ServiceLimits are not read here.
type ServiceLimits struct {
	MemoryBytes int64
	Tasks       int64
	CPUPercent  int64
}

// ReadServiceLimits always fails here.
func ReadServiceLimits() (ServiceLimits, error) { return ServiceLimits{}, errNoCgroups }
