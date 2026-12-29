// Package service installs and controls the agent as a system service: a
// systemd unit on Linux, a Windows service on Windows. Stream A implements it
// (step 9) and the updater calls it.
package service

import (
	"context"

	"github.com/yogzblr/imas/v2/internal/notbuilt"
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

// New returns the controller for this platform.
func New() Controller { return stub{} }

type stub struct{}

var errStub = notbuilt.Error("service control")

func (stub) Install(context.Context, Spec) error            { return errStub }
func (stub) Uninstall(context.Context, string) error        { return errStub }
func (stub) Start(context.Context, string) error            { return errStub }
func (stub) Stop(context.Context, string) error             { return errStub }
func (stub) Status(context.Context, string) (Status, error) { return "", errStub }
