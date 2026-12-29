//go:build !linux && !windows

package service

import (
	"context"

	"github.com/yogzblr/imas/v2/internal/notbuilt"
)

// New returns a controller that refuses everything: only Linux and Windows
// are supported.
func New() Controller { return stub{} }

type stub struct{}

var errStub = notbuilt.Error("service control on this platform")

func (stub) Install(context.Context, Spec) error            { return errStub }
func (stub) Uninstall(context.Context, string) error        { return errStub }
func (stub) Start(context.Context, string) error            { return errStub }
func (stub) Stop(context.Context, string) error             { return errStub }
func (stub) Status(context.Context, string) (Status, error) { return "", errStub }
