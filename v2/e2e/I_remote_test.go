// Stream I end-to-end: what the agent offers for running commands through
// appdeploy, and what it refuses, through jobctl and the real agent.
package e2e

import (
	"runtime"
	"strings"
	"testing"
)

// The agent has no ssh or winrm action. A workflow that names one is refused
// before any step runs, even when the step comes after others, in a later
// layer, and the agent's allowlist still names it.
func TestIRemoteRemovedActionsRefused(t *testing.T) {
	for _, action := range []string{"ssh", "winrm"} {
		for _, mode := range []string{"run", "plan"} {
			t.Run(action+"/"+mode, func(t *testing.T) {
				e := New(t, "-allow", "appdeploy,file,ssh,winrm")
				marker := e.Path("ran")
				bundle := bundleDir(t, e, "app", `name: Removed
jobs:
  - name: first
    steps:
      - name: mark
        uses: file
        with: {action: mkdir, path: "{{ params.dest }}/ran"}
  - name: later
    needs: [first]
    steps:
      - name: remote
        uses: `+action+`
        with: {hosts: h.example, command: id}
`)
				res, log := appdeployJob(t, e, bundle, mode, 60, map[string]string{"dest": e.Dir}, nil)
				if res == nil || res.Status != "failed" {
					t.Fatalf("%+v %s", res, log)
				}
				if want := `unknown action "` + action + `"`; !strings.Contains(res.Body.Error, want) {
					t.Errorf("error %q lacks %q", res.Body.Error, want)
				}
				if exists(marker) {
					t.Fatal("a step ran before the refusal")
				}
			})
		}
	}
}

// windows_shell runs local PowerShell through a real job.
func TestIRemoteWindowsShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows_shell runs on Windows only")
	}
	e := New(t, "-allow", "appdeploy,windows_shell")
	bundle := bundleDir(t, e, "app", `name: Local
jobs:
  - name: a
    steps:
      - name: local
        uses: windows_shell
        output: local
        with: {command: Write-Output local-ran}
`)
	res, log := appdeployJob(t, e, bundle, "run", 120, map[string]string{"dest": e.Dir}, nil)
	if res == nil || res.Status != "succeeded" {
		t.Fatalf("%+v %s", res, log)
	}
	if !strings.Contains(string(res.Body.Output), "local-ran") {
		t.Errorf("output lacks local-ran: %s", res.Body.Output)
	}
}

// windows_shell is refused elsewhere before any step runs.
func TestIRemoteWindowsShellRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("windows_shell runs here")
	}
	e := New(t, "-allow", "appdeploy,shell,windows_shell")
	marker := e.Path("ran")
	bundle := bundleDir(t, e, "app", `name: Remote
jobs:
  - name: a
    steps:
      - name: first
        uses: shell
        with: {command: "touch '`+marker+`'"}
      - name: second
        uses: windows_shell
        with: {command: Write-Output x}
`)
	res, log := appdeployJob(t, e, bundle, "run", 60, map[string]string{"dest": e.Dir}, nil)
	if res == nil || res.Status != "failed" {
		t.Fatalf("%+v %s", res, log)
	}
	if exists(marker) {
		t.Fatal("a step ran before the refusal")
	}
}
