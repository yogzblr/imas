// Package kube holds the Kubernetes and helm actions. Stream E implements them (step 8c and the diffs of 8d).
package kube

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
		"kube-apply",
		"kube-exec",
		"kube-logs",
		"kube-scale",
		"kube-rollout",
		"kube-namespace",
		"kube-resource",
		"kube-node",
		"kube-port-forward",
		"kube-pod-restart",
		"helm",
	} {
		registry.Register(name, stub(name))
	}
}
