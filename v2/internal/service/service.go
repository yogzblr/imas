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
	switch {
	case !validName.MatchString(s.Name):
		return errors.New("service: bad service name")
	case !filepath.IsAbs(s.Executable):
		return errors.New("service: the executable must be an absolute path")
	}
	return nil
}
