package main

import (
	"slices"
	"testing"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

// The agent ships no tool for reaching another host.
func TestNoRemoteHostActions(t *testing.T) {
	names := registry.Names()
	for _, a := range []string{"ssh", "winrm"} {
		if slices.Contains(names, a) {
			t.Errorf("the agent registers %q: %v", a, names)
		}
	}
	if !slices.Contains(names, "windows_shell") {
		t.Errorf("windows_shell is not registered: %v", names)
	}
}
