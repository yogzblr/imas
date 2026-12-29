// Package remote holds the ssh, winrm and windows_shell actions. Stream D implements them (step 8b).
package remote

import (
	"context"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/notbuilt"
)

// stub refuses a workflow that uses it before any step runs.
type stub string

func (s stub) Check(map[string]any) error { return notbuilt.Error(string(s)) }

func (s stub) Run(context.Context, registry.Env, map[string]any) (registry.Output, error) {
	return registry.Output{}, notbuilt.Error(string(s))
}

func init() {
	for _, name := range []string{
		"ssh",
		"winrm",
		"windows_shell",
	} {
		registry.Register(name, stub(name))
	}
}
