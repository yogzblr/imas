package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/envelope"
	"github.com/yogzblr/imas/v2/internal/lock"
	"github.com/yogzblr/imas/v2/internal/payload"
	"github.com/yogzblr/imas/v2/internal/proxy"
	"github.com/yogzblr/imas/v2/internal/secret"
	"github.com/yogzblr/imas/v2/schemas"
)

const maxTimeout = 24 * time.Hour

var jobIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// Executor runs one request in a separate process and stops the whole process
// tree when ctx ends.
type Executor func(context.Context, actions.Request) (actions.Response, error)

// Runner handles job records: it verifies, records and runs them, and lets a
// cancel job stop the executor job that is running. One Runner serves both
// lanes; the caller runs at most one job per lane at a time.
type Runner struct {
	Config Config
	Exec   Executor
	Now    func() time.Time

	jobs *dirs
	mu   sync.Mutex
	cur  *running
}

// running is the executor job in progress.
type running struct {
	id      string
	attempt int
	cancel  context.CancelCauseFunc
	done    chan struct{}
}

var errCancelled = errors.New("cancelled by a cancel job")

// cancelWait bounds how long a cancel waits for its target to finish.
const cancelWait = 30 * time.Second

// NewRunner returns a Runner. now may be nil.
func NewRunner(c Config, run Executor, now func() time.Time) *Runner {
	if now == nil {
		now = time.Now
	}
	root := c.JobDir
	if root == "" {
		root = filepath.Join(c.StateDir, "jobs")
	}
	jobs := newDirs(root)
	jobs.locks = filepath.Join(c.StateDir, "joblocks")
	return &Runner{Config: c, Exec: run, Now: now, jobs: jobs}
}

// Sweep removes job directories that no running job owns.
func (r *Runner) Sweep() error { return r.jobs.sweep() }

// Run handles one job record of either lane, for "agent run".
func Run(ctx context.Context, c Config, record []byte, run Executor, now func() time.Time) ([]byte, error) {
	return NewRunner(c, run, now).Handle(ctx, record, "")
}

// Handle handles one job record. lane, if not empty, is the lane the record
// arrived on: a job signed for the other lane is refused. An error means the
// job was refused before it could be trusted or had already been taken, and no
// result is produced. Otherwise the returned bytes are the signed result,
// whatever its status.
func (r *Runner) Handle(ctx context.Context, record []byte, lane string) ([]byte, error) {
	c := r.Config
	j, err := envelope.VerifyJob(record, c.JobKeys)
	if err != nil {
		return nil, fmt.Errorf("refused: %w", err)
	}
	if err := check(c, j, r.Now()); err != nil {
		return nil, fmt.Errorf("refused: %w", err)
	}
	if lane != "" && j.Lane != lane {
		return nil, fmt.Errorf("refused: a %s job arrived on the %s lane", j.Lane, lane)
	}
	key, ok := c.EncKeys[j.Payload.KeyID]
	if !ok {
		return nil, fmt.Errorf("refused: unknown encryption key %q", j.Payload.KeyID)
	}
	plain, err := envelope.OpenPayload(j, key)
	if err != nil {
		return nil, fmt.Errorf("refused: payload: %w", err)
	}
	// Record the job before running it: a copied file cannot run twice.
	if err := claim(c.StateDir, j.JobID, j.Attempt); err != nil {
		return nil, err
	}

	res := envelope.Result{
		JobID: j.JobID, Attempt: j.Attempt, Tenant: j.Tenant, AgentID: j.AgentID,
		Type: j.Type, StartedAt: r.Now().UTC().Truncate(time.Second), Version: 1,
	}
	var resp actions.Response
	if j.Type == envelope.TypeCancel {
		resp = r.cancel(ctx, j, plain, &res)
	} else {
		resp = r.execute(ctx, j, plain, &res)
	}
	res.FinishedAt = r.Now().UTC().Truncate(time.Second)
	res.ExitCode = resp.ExitCode

	body, err := encode(&resp)
	res.Truncated = resp.Truncated
	if err != nil {
		return nil, err
	}
	return envelope.SealResult(res, j.ResultKey, body, ed25519.NewKeyFromSeed(c.SignSeed))
}

// encode marshals the response, cutting output until it fits in
// actions.MaxBody. The structured output goes whole or not at all.
func encode(r *actions.Response) ([]byte, error) {
	for {
		body, err := json.Marshal(r)
		if err != nil || len(body) <= actions.MaxBody {
			return body, err
		}
		switch {
		case len(r.Stdout)+len(r.Stderr) > 0:
			r.Stdout = r.Stdout[:len(r.Stdout)/2]
			r.Stderr = r.Stderr[:len(r.Stderr)/2]
		case r.Output != nil:
			r.Output = nil
		case r.Error != "":
			r.Error = r.Error[:len(r.Error)/2]
		default:
			return nil, errors.New("response is over the size limit")
		}
		r.Truncated = true
	}
}

func check(c Config, j envelope.Job, now time.Time) error {
	switch {
	case j.Tenant != c.Tenant || j.AgentID != c.AgentID:
		return errors.New("job is for another agent")
	case now.Before(j.NotBefore) || !now.Before(j.Expires):
		return errors.New("job is outside its validity window")
	case j.Expires.Sub(j.NotBefore) > c.maxValidity():
		return fmt.Errorf("job is valid for more than %s", c.maxValidity())
	case j.EnvelopeVersion != 1:
		return errors.New("unknown envelope version")
	case !jobIDPattern.MatchString(j.JobID) || j.Attempt < 1:
		return errors.New("bad job id or attempt")
	case j.Limits.TimeoutSeconds < 1 || j.Limits.TimeoutSeconds > int(maxTimeout/time.Second):
		return errors.New("bad timeout")
	}
	return envelope.CheckLane(j)
}

// cancel stops the running executor job if the target matches it. The target
// reports "cancelled" and the cancel succeeds; otherwise the cancel fails with
// the reason "not_running". The cancel waits until the target's processes and
// directory are gone.
func (r *Runner) cancel(ctx context.Context, j envelope.Job, plain []byte, res *envelope.Result) actions.Response {
	if err := schemas.Validate(schemas.Cancel, plain); err != nil {
		res.Status = "failed"
		return actions.Response{ExitCode: -1, Error: err.Error()}
	}
	r.mu.Lock()
	cur := r.cur
	if cur == nil || cur.id != j.Target.JobID || cur.attempt != j.Target.Attempt {
		// The target may still arrive: it can be waiting behind another job.
		// It must not run after this answer.
		err := forbid(r.Config.StateDir, j.Target.JobID, j.Target.Attempt)
		r.mu.Unlock()
		if err != nil {
			res.Status = "failed"
			return actions.Response{ExitCode: -1, Error: "cannot record the cancel: " + err.Error()}
		}
		reason := "not_running"
		res.Status, res.Reason = "failed", &reason
		return actions.Response{ExitCode: -1, Error: "the target job is not running"}
	}
	cur.cancel(errCancelled)
	r.mu.Unlock()
	select {
	case <-cur.done:
		res.Status = "succeeded"
		return actions.Response{}
	case <-time.After(cancelWait):
		res.Status = "failed"
		return actions.Response{ExitCode: -1, Error: "the target job did not stop in time"}
	case <-ctx.Done():
		res.Status = "failed"
		return actions.Response{ExitCode: -1, Error: "interrupted"}
	}
}

func (r *Runner) execute(ctx context.Context, j envelope.Job, plain []byte, res *envelope.Result) actions.Response {
	c := r.Config
	fail := func(msg string) actions.Response {
		res.Status = "failed"
		return actions.Response{ExitCode: -1, Error: msg}
	}
	failExec := func(err error) actions.Response {
		var ee *ExecError
		if errors.As(err, &ee) {
			reason := ee.Reason
			res.Reason = &reason
		}
		return fail(err.Error())
	}
	// A job that asks for a user it cannot be run as is never run as anyone
	// else.
	var sw *userSwitch
	if j.Policy.RunAs != nil {
		var err error
		if sw, err = resolveUser(*j.Policy.RunAs); err != nil {
			return failExec(err)
		}
	}
	req, err := payload.Request(j.Type, plain, c.AllowedActions)
	if err != nil {
		return fail(err.Error())
	}
	// The job can be cancelled from here on, the wait for the lock included.
	jobCtx, cancelJob := context.WithCancelCause(ctx)
	run := &running{id: j.JobID, attempt: j.Attempt, cancel: cancelJob, done: make(chan struct{})}
	cancelled := func() actions.Response {
		res.Status = "cancelled"
		msg := "job cancelled"
		if context.Cause(jobCtx) != errCancelled && ctx.Err() != nil {
			msg = "agent is stopping"
		}
		return actions.Response{ExitCode: -1, Error: msg}
	}
	r.mu.Lock()
	if forbidden(c.StateDir, j.JobID, j.Attempt) {
		r.mu.Unlock()
		cancelJob(nil)
		return cancelled()
	}
	r.cur = run
	r.mu.Unlock()
	// Runs last: the directory and the lock are gone before a cancel is
	// answered.
	defer func() {
		cancelJob(nil)
		r.mu.Lock()
		r.cur = nil
		r.mu.Unlock()
		close(run.done)
	}()
	// Executor jobs hold the lock shared, so that an update waits for them.
	if c.LockFile != "" {
		l, err := lock.Shared(jobCtx, c.LockFile)
		if err != nil {
			if jobCtx.Err() != nil {
				return cancelled()
			}
			return fail("lock: " + err.Error())
		}
		defer l.Unlock()
	}
	if jobCtx.Err() != nil {
		return cancelled()
	}
	// The wait for the lock can be long: the job must still be valid now.
	if !r.Now().Before(j.Expires) {
		return fail("the job expired while waiting for the lock")
	}
	dir, release, err := r.jobs.create(j.JobID, j.Attempt)
	if err != nil {
		return fail("job directory: " + err.Error())
	}
	// Removed on every end path.
	defer release()
	if err := giveDir(dir, sw); err != nil {
		return failExec(&ExecError{Reason: ReasonUserSwitchFailed, Err: fmt.Errorf("job directory: %w", err)})
	}

	req.Job = actions.Job{ID: j.JobID, Attempt: j.Attempt, Allowed: c.AllowedActions, Dir: dir}
	// The proxy, if one is set, is the only proxy the child sees.
	px, err := proxy.Load(c.Proxy)
	if err != nil {
		return fail("proxy: " + err.Error())
	}
	var mask secret.Masker
	mask.Add(px.Secrets()...)
	tctx, cancel := context.WithTimeout(withMask(withLimits(withEnv(withUser(jobCtx, sw), px.Env()), c.limits()), &mask), time.Duration(j.Limits.TimeoutSeconds)*time.Second)
	defer cancel()
	resp, err := r.Exec(tctx, req)
	resp.Stdout, resp.Stderr, resp.Error = mask.String(resp.Stdout), mask.String(resp.Stderr), mask.String(resp.Error)
	if len(resp.Output) > 0 {
		// The masker knows the JSON-escaped forms too. If masking ever left
		// the output invalid it is dropped rather than sent with a secret.
		masked := json.RawMessage(mask.String(string(resp.Output)))
		if json.Valid(masked) {
			resp.Output = masked
		} else {
			resp.Output, resp.Truncated = nil, true
			if resp.Error == "" {
				resp.Error = "the structured output held a secret and was dropped"
			}
		}
	}
	switch {
	case context.Cause(jobCtx) == errCancelled:
		res.Status, resp.ExitCode, resp.Error = "cancelled", -1, "job cancelled"
	case errors.Is(tctx.Err(), context.DeadlineExceeded):
		res.Status, resp.ExitCode, resp.Error = "timed_out", -1, "job timed out"
	case ctx.Err() != nil:
		res.Status, resp.ExitCode, resp.Error = "cancelled", -1, "agent is stopping"
	case err != nil:
		return failExec(fmt.Errorf("executor: %w", err))
	case resp.ExitCode == 0 && resp.Error == "":
		res.Status = "succeeded"
	default:
		res.Status = "failed"
	}
	return resp
}

// forbid records that a job attempt was cancelled before it was seen.
func forbid(stateDir, jobID string, attempt int) error {
	if !jobIDPattern.MatchString(jobID) {
		return nil // no job with this id is ever run
	}
	path := forbidPath(stateDir, jobID, attempt)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, nil, 0o600)
}

func forbidden(stateDir, jobID string, attempt int) bool {
	_, err := os.Lstat(forbidPath(stateDir, jobID, attempt))
	// Anything but a clear "no such file" keeps the job from running.
	return !errors.Is(err, fs.ErrNotExist)
}

func forbidPath(stateDir, jobID string, attempt int) string {
	return filepath.Join(stateDir, "seen", fmt.Sprintf("%s.%d.cancel", jobID, attempt))
}

func claim(stateDir, jobID string, attempt int) error {
	dir := filepath.Join(stateDir, "seen")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("%s.%d", jobID, attempt)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("refused: job %s attempt %d has already been taken", jobID, attempt)
	}
	if err != nil {
		return err
	}
	return f.Close()
}
