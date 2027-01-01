package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/proctree"
	"github.com/yogzblr/imas/v2/internal/settings"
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

// useCgroups is false only in tests of the way without them.
var useCgroups = true

type switchKey struct{}

func withUser(ctx context.Context, sw *userSwitch) context.Context {
	return context.WithValue(ctx, switchKey{}, sw)
}

type limitsKey struct{}

// withLimits sets the limits of the executor that SelfExecutor starts.
func withLimits(ctx context.Context, l settings.Limits) context.Context {
	return context.WithValue(ctx, limitsKey{}, l)
}

func limitsFrom(ctx context.Context) settings.Limits {
	l, _ := ctx.Value(limitsKey{}).(settings.Limits)
	return l
}

// unapplied is told which limits could not be set on this host, so that the
// self-report does not claim them. It is set by Serve.
var unapplied = func(...string) {}

type extraEnvKey struct{}

// withEnv adds variables to the child's environment, after ChildEnv's own.
func withEnv(ctx context.Context, env []string) context.Context {
	return context.WithValue(ctx, extraEnvKey{}, env)
}

func userFrom(ctx context.Context) *userSwitch {
	sw, _ := ctx.Value(switchKey{}).(*userSwitch)
	return sw
}

// childStderr is where the child's stderr goes, after masking; tests replace it.
var childStderr io.Writer = os.Stderr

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
	if extra, ok := ctx.Value(extraEnvKey{}).([]string); ok {
		cmd.Env = append(cmd.Env, extra...)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return resp, err
	}
	var out bytes.Buffer
	// The child has the proxy password in its environment and may print it.
	errOut := newMaskWriter(childStderr, maskFrom(ctx))
	defer errOut.Close()
	cmd.Stdout, cmd.Stderr = &out, errOut
	cmd.WaitDelay = 5 * time.Second
	g := prepare(cmd, sw, limitsFrom(ctx))

	if err := cmd.Start(); err != nil {
		g.close()
		if sw != nil {
			return resp, &ExecError{Reason: ReasonUserSwitchFailed, Err: fmt.Errorf("start as %q: %w", sw.name, err)}
		}
		return resp, err
	}
	// The child is blocked reading stdin, so it has started nothing yet.
	if err := g.attach(cmd); err != nil {
		g.killRunning()
		_ = cmd.Wait()
		return resp, fmt.Errorf("process group: %w", err)
	}
	defer g.close()
	if _, err := stdin.Write(append(in, '\n')); err != nil {
		g.killRunning()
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
			g.killRunning()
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

// RunChild is the ChildCommand side of SelfExecutor. The request is the first
// JSON value on in, and in stays open: when it ends, the core wants the action
// stopped, so the context is cancelled and the action answers with what it
// has. This also stops the action if the core dies.
//
// Once the action has returned, whatever it started and is still running is
// killed, also what left its process group (see internal/proctree).
func RunChild(in io.Reader, out io.Writer) error {
	// Before anything starts, so that orphans stay below this process.
	if err := proctree.BecomeSubreaper(); err != nil {
		fmt.Fprintln(os.Stderr, "agent: cannot collect orphaned processes:", err)
	}
	dec := json.NewDecoder(in)
	var req actions.Request
	if err := dec.Decode(&req); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, io.MultiReader(dec.Buffered(), in))
		cancel()
	}()
	resp := actions.Run(ctx, req)
	proctree.KillOrphans()
	return json.NewEncoder(out).Encode(resp)
}
