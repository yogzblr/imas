// Package remote holds the ssh, winrm and windows_shell actions (step 8b).
//
// Each action registers itself from here. All three:
//   - refuse unknown "with" fields in Check, before the first step runs;
//   - stop everything they started, locally and on the remote side as far as
//     the protocol allows, when ctx ends;
//   - register every credential with env.Mask before use and pass every error
//     through it;
//   - have no option that skips certificate or host-key verification, except
//     the documented ssh "strict_host_key: false".
package remote

import "github.com/yogzblr/imas/v2/internal/appdeploy/registry"

func init() {
	registry.Register("ssh", sshAction{})
	registry.Register("winrm", winrmAction{})
	registry.Register("windows_shell", windowsShell{})
}
