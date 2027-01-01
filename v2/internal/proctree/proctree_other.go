//go:build !linux

package proctree

import "errors"

// Only Linux can follow a process out of its group. On other Unix systems the
// process group is all that is killed; Windows uses a Job Object.

// BecomeSubreaper does nothing here.
func BecomeSubreaper() error { return nil }

// KillBelow does nothing here.
func KillBelow(int) {}

// KillOrphans does nothing here.
func KillOrphans() {}

// Group is a cgroup, which only Linux has.
type Group struct{}

// NewGroup always fails here.
var errNoCgroups = errors.New("no cgroups here")

func NewGroup(int) (*Group, error) { return nil, errNoCgroups }

// Kill does nothing.
func (*Group) Kill() {}

// Close does nothing.
func (*Group) Close() {}
