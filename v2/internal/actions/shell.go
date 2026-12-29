package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"time"
)

type shellArgs struct {
	Command string            `json:"command"`
	Dir     string            `json:"dir"`
	Env     map[string]string `json:"env"`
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

func shell(ctx context.Context, raw json.RawMessage) Response {
	var a shellArgs
	if err := strict(raw, &a); err != nil {
		return Response{ExitCode: -1, Error: "shell: " + err.Error()}
	}
	if a.Command == "" {
		return Response{ExitCode: -1, Error: "shell: command is empty"}
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", a.Command)
	cmd.Dir = a.Dir
	cmd.Env = cmd.Environ()
	for k, v := range a.Env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, errOut := &limited{limit: MaxOutput / 2}, &limited{limit: MaxOutput / 2}
	cmd.Stdout, cmd.Stderr = out, errOut
	// Do not wait for ever on a background process that holds the pipes.
	cmd.WaitDelay = 2 * time.Second

	err := cmd.Run()
	r := Response{Stdout: out.buf.String(), Stderr: errOut.buf.String(), Truncated: out.cut || errOut.cut}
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

func strict(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
