// Package remote holds the windows_shell action (step 8b).
//
// The package once held ssh and winrm actions too. An agent runs on every host,
// so it ships no tool for reaching another one; scripts/imports.sh keeps the
// client libraries for that out of this module.
//
// The action registers itself from here. It:
//   - refuses unknown "with" fields in Check, before the first step runs;
//   - stops what it started when ctx ends;
//   - passes every error through env.Mask.
package remote

import "github.com/yogzblr/imas/v2/internal/appdeploy/registry"

func init() { registry.Register("windows_shell", windowsShell{}) }
