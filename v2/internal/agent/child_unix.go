//go:build !windows

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
)

// ChildCommand is the hidden verb under which the binary runs one action.
const ChildCommand = "__exec"

// SelfExecutor starts this binary again for one action. The request goes to
// the child on stdin and the response comes back on stdout, so clear text is
// never written to disk. The child leads its own process group, which is
// killed on timeout and again when the child ends.
func SelfExecutor(ctx context.Context, req actions.Request) (actions.Response, error) {
	var resp actions.Response
	exe, err := os.Executable()
	if err != nil {
		return resp, err
	}
	in, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	cmd := exec.CommandContext(ctx, exe, ChildCommand)
	var out bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), &out, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second

	err = cmd.Run()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // leftovers
	}
	if err != nil {
		return resp, err
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		return resp, errors.New("child returned no valid response")
	}
	return resp, nil
}
