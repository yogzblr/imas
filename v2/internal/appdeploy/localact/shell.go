package localact

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

type shellArgs struct {
	Command string            `json:"command"`
	Dir     string            `json:"dir,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

func init() { register("shell", []string{"command"}, runShell) }

// capped keeps the first limit bytes and drops the rest.
type capped struct {
	buf bytes.Buffer
	max int
	cut bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); len(p) > room {
		c.buf.Write(p[:room])
		c.cut = true
	} else {
		c.buf.Write(p)
	}
	return len(p), nil
}

// shellCommand is "sh -c" on Unix and PowerShell on Windows.
func shellCommand(ctx context.Context, command string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command)
	}
	return exec.CommandContext(ctx, "/bin/sh", "-c", command)
}

func runShell(ctx context.Context, env registry.Env, a shellArgs) (registry.Output, error) {
	if strings.TrimSpace(a.Command) == "" {
		return registry.Output{}, errors.New("shell: command is empty")
	}
	dir := env.ManifestDir
	if a.Dir != "" {
		var err error
		if dir, err = abs(env, a.Dir); err != nil {
			return registry.Output{}, fmt.Errorf("shell: dir: %w", err)
		}
	}
	cmd := shellCommand(ctx, a.Command)
	cmd.Dir = dir
	cmd.Env = append([]string(nil), env.Environ...)
	for k, v := range a.Env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
			return registry.Output{}, errors.New("shell: env: bad name or value")
		}
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, errOut := &capped{max: actions.MaxOutput / 2}, &capped{max: 4096}
	cmd.Stdout, cmd.Stderr = out, errOut
	cmd.Stdin = nil
	own(cmd)
	// A background process that keeps the pipes open must not hold the step.
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	killTree(cmd) // anything the command left behind
	stdout := out.buf.String()
	if out.cut {
		stdout = env.Mask.TrimCut(stdout)
	}
	res := registry.Output{Stdout: stdout}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	var exit *exec.ExitError
	switch {
	case err == nil, errors.Is(err, exec.ErrWaitDelay):
		return res, nil
	case errors.As(err, &exit):
		// Masked before it is shortened: a secret that was cut would no
		// longer be found.
		detail := errOut.buf.String()
		if errOut.cut {
			detail = env.Mask.TrimCut(detail)
		}
		detail = strings.TrimSpace(env.Mask.String(detail))
		if len(detail) > 0 {
			detail = ": " + lastLine(detail)
		}
		return res, fmt.Errorf("shell: exit status %d%s", exit.ExitCode(), detail)
	}
	return res, fmt.Errorf("shell: %s", errMsg(err))
}

func errMsg(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func lastLine(s string) string {
	s = strings.TrimRight(s, "\r\n ")
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
