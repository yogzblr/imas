package remote

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

type windowsShellArgs struct {
	Command string            `json:"command"`
	Dir     string            `json:"dir"`
	Env     map[string]string `json:"env"`
}

// windowsShell runs a command in local Windows PowerShell. On any other system
// it is an error, found before the first step runs.
type windowsShell struct{}

func (windowsShell) Check(with map[string]any) error {
	if err := registry.CheckKeys(with, windowsShellArgs{}); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		return errors.New("appdeploy: windows_shell: this action runs on Windows only")
	}
	return requireKeys(with, "command")
}

func (windowsShell) Run(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	if runtime.GOOS != "windows" {
		return registry.Output{}, errors.New("appdeploy: windows_shell: this action runs on Windows only")
	}
	var a windowsShellArgs
	if err := registry.Decode(with, &a); err != nil {
		return registry.Output{}, fail(env, "windows_shell", err)
	}
	if a.Command == "" {
		return registry.Output{}, fail(env, "windows_shell", "command is empty")
	}
	dir := env.WorkDir
	if dir == "" {
		dir = os.TempDir()
	}
	// The script goes into a file: nothing of it appears in a process list.
	f, err := os.CreateTemp(dir, "ws-*.ps1")
	if err != nil {
		return registry.Output{}, fail(env, "windows_shell", "cannot write the script")
	}
	script := f.Name()
	defer os.Remove(script)
	_, werr := f.Write(psScript(a.Command))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return registry.Output{}, fail(env, "windows_shell", "cannot write the script")
	}

	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script)
	cmd.Dir = rel(env.ManifestDir, a.Dir)
	if a.Dir == "" {
		cmd.Dir = env.ManifestDir
	}
	cmd.Env = append(append([]string{}, env.Environ...), envPairs(a.Env)...)
	out, errOut := &capBuffer{}, &capBuffer{}
	cmd.Stdout, cmd.Stderr = out, errOut
	// A background process that keeps the pipes open must not hold the step.
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	res := registry.Output{Stdout: out.text(env.Mask)}
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return res, fail(env, "windows_shell", "stopped: "+ctx.Err().Error())
	case err == nil, errors.Is(err, exec.ErrWaitDelay):
		return res, nil
	case errors.As(err, &exit):
		detail := fmt.Sprintf("command exited with status %d", exit.ExitCode())
		// Masked before the end is taken, which would cut a secret.
		if t := tail(env.Mask.String(cleanCLIXML(errOut.text(env.Mask))), 500); t != "" {
			detail += ": " + t
		}
		return res, fail(env, "windows_shell", detail)
	}
	return res, fail(env, "windows_shell", "cannot start powershell.exe")
}

func envPairs(m map[string]string) []string {
	var out []string
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}
