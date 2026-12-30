package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
)

// ChildCommand is the hidden verb under which the binary runs one action.
const ChildCommand = "__exec"

// stopGrace is how long a child has, after its stdin is closed, to stop its
// own processes and hand back the output so far. After that its whole process
// tree is killed.
const stopGrace = 10 * time.Second

// Reasons a result carries when a job could not be run as asked.
const (
	ReasonInvalidUser      = "invalid_user"
	ReasonUserSwitchFailed = "user_switch_failed"
)

// ExecError is an executor failure with a result reason.
type ExecError struct {
	Reason string
	Err    error
}

func (e *ExecError) Error() string { return e.Err.Error() }
func (e *ExecError) Unwrap() error { return e.Err }

// userSwitch is the account a job runs as.
type userSwitch struct {
	name, home string
	uid, gid   uint32
	groups     []uint32
}

type switchKey struct{}

func withUser(ctx context.Context, sw *userSwitch) context.Context {
	return context.WithValue(ctx, switchKey{}, sw)
}

func userFrom(ctx context.Context) *userSwitch {
	sw, _ := ctx.Value(switchKey{}).(*userSwitch)
	return sw
}

// SelfExecutor starts this binary again for one action. The request goes to
// the child on stdin, which stays open: when the job's context ends the core
// closes it, and the child then stops what it started and answers with the
// output so far. The child's response comes back on stdout, so clear text is
// never written to disk. The child has a minimal environment (ChildEnv) and
// its own job directory as working directory, and everything it started is
// killed when it ends.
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
	sw := userFrom(ctx)
	// Not CommandContext: stopping is done by hand, in two stages.
	cmd := exec.Command(exe, ChildCommand)
	cmd.Dir = req.Job.Dir
	cmd.Env = ChildEnv(req.Job.Dir, sw)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return resp, err
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, os.Stderr
	cmd.WaitDelay = 5 * time.Second
	g := prepare(cmd, sw)

	if err := cmd.Start(); err != nil {
		g.close()
		if sw != nil {
			return resp, &ExecError{Reason: ReasonUserSwitchFailed, Err: fmt.Errorf("start as %q: %w", sw.name, err)}
		}
		return resp, err
	}
	// The child is blocked reading stdin, so it has started nothing yet.
	if err := g.attach(cmd); err != nil {
		g.kill()
		_ = cmd.Wait()
		return resp, fmt.Errorf("process group: %w", err)
	}
	defer g.close()
	if _, err := stdin.Write(append(in, '\n')); err != nil {
		g.kill()
		_ = cmd.Wait()
		return resp, err
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = stdin.Close()
		select {
		case err = <-done:
		case <-time.After(stopGrace):
			g.kill()
			err = <-done
		}
	}
	g.kill() // whatever the child left behind
	if err != nil && out.Len() == 0 {
		return resp, err
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		return resp, errors.New("child returned no valid response")
	}
	return resp, nil
}
