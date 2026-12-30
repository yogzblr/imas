package actions

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"time"
)

type shellArgs struct {
	Command string            `json:"command"`
	Dir     string            `json:"dir"`
	Env     map[string]string `json:"env"`
	// Shell selects powershell or cmd on Windows; it is refused elsewhere.
	Shell string `json:"shell"`
}

// limited keeps the first limit bytes and drops the rest.
type limited struct {
	buf   bytes.Buffer
	limit int
	cut   bool
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.limit - l.buf.Len(); len(p) > room {
		l.buf.Write(p[:room])
		l.cut = true
	} else {
		l.buf.Write(p)
	}
	return len(p), nil
}

func init() { Register("shell", shell) }

// shell runs a command and returns what it wrote. When ctx ends it kills the
// command and everything it started, and still returns the output so far.
// The command's environment is this process's, which the agent has already
// reduced to a minimal one (agent.ChildEnv), plus the job's own `env`.
func shell(ctx context.Context, req Request) Response {
	var a shellArgs
	if err := Decode(req.With, &a); err != nil {
		return Response{ExitCode: -1, Error: "shell: " + err.Error()}
	}
	if a.Command == "" {
		return Response{ExitCode: -1, Error: "shell: command is empty"}
	}
	cmd, err := command(a)
	if err != nil {
		return Response{ExitCode: -1, Error: "shell: " + err.Error()}
	}
	cmd.Dir = a.Dir
	if cmd.Dir == "" {
		cmd.Dir = req.Job.Dir
	}
	cmd.Env = os.Environ()
	for k, v := range a.Env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, errOut := &limited{limit: MaxOutput / 2}, &limited{limit: MaxOutput / 2}
	cmd.Stdout, cmd.Stderr = out, errOut
	// Do not wait for ever on a background process that holds the pipes.
	cmd.WaitDelay = 2 * time.Second
	tree := prepare(cmd)

	r := Response{}
	if err := cmd.Start(); err != nil {
		return Response{ExitCode: -1, Error: "shell: " + err.Error()}
	}
	defer tree.close()
	if err := tree.attach(cmd); err != nil {
		tree.kill()
		_ = cmd.Wait()
		return Response{ExitCode: -1, Error: "shell: " + err.Error()}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-ctx.Done():
		tree.killRunning()
		err = <-done
	}
	tree.kill() // background processes the command left behind
	r.Stdout, r.Stderr, r.Truncated = out.buf.String(), errOut.buf.String(), out.cut || errOut.cut
	var exit *exec.ExitError
	switch {
	case err == nil, errors.Is(err, exec.ErrWaitDelay):
	case errors.As(err, &exit):
		r.ExitCode = exit.ExitCode()
	default:
		r.ExitCode, r.Error = -1, "shell: "+err.Error()
	}
	return r
}
