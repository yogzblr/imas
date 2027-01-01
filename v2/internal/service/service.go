// Package service installs and controls the agent as a system service: a
// systemd unit on Linux, a Windows service on Windows. The updater calls it.
package service

import (
	"context"
	"errors"
	"path/filepath"
	"regexp"
)

type Status string

const (
	NotInstalled Status = "not_installed"
	Stopped      Status = "stopped"
	Running      Status = "running"
)

// Spec describes the service to install. Executable is an absolute path and
// Args are passed as they are, without a shell.
type Spec struct {
	Name        string
	Description string
	Executable  string
	Args        []string
	// Limits bound the whole service: the core and every job. They are set by
	// the service manager (systemd directives here; on Windows the agent puts
	// itself in a Job Object at start).
	Limits *Limits
	// JobsTmpfs makes the jobs root a size-capped tmpfs (Linux only).
	JobsTmpfs *Tmpfs
	// StopPost is run by systemd after the service ended, with the service
	// manager's verdict in its environment (Linux only).
	StopPost []string
}

// Limits of a service. Zero means not set.
type Limits struct {
	MemoryBytes int64
	Tasks       int
	CPUPercent  int // of one CPU
}

// Tmpfs is a size-capped memory file system for Path.
type Tmpfs struct {
	Path      string
	SizeBytes int64
}

// Controller drives the platform's service manager. Stop returns only once the
// service's processes have ended.
type Controller interface {
	Install(ctx context.Context, spec Spec) error
	Uninstall(ctx context.Context, name string) error
	Start(ctx context.Context, name string) error
	Stop(ctx context.Context, name string) error
	Status(ctx context.Context, name string) (Status, error)
}

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func (s Spec) check() error {
	if l := s.Limits; l != nil && (l.MemoryBytes < 0 || l.Tasks < 0 || l.CPUPercent < 0) {
		return errors.New("service: a limit is negative")
	}
	if t := s.JobsTmpfs; t != nil && (!filepath.IsAbs(t.Path) || t.SizeBytes <= 0 || t.Path == "/") {
		return errors.New("service: the tmpfs needs an absolute path other than / and a size")
	}
	for _, a := range s.StopPost {
		if a == "" {
			return errors.New("service: empty word in the stop-post command")
		}
	}
	switch {
	case !validName.MatchString(s.Name):
		return errors.New("service: bad service name")
	case !filepath.IsAbs(s.Executable):
		return errors.New("service: the executable must be an absolute path")
	}
	return nil
}
