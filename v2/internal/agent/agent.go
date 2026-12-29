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
	"slices"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/envelope"
)

// jobType is the executor-lane type this build runs.
const jobType = "appdeploy"

const maxTimeout = 24 * time.Hour

var jobIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// Executor runs one request in a separate process and stops the whole process
// tree when ctx ends.
type Executor func(context.Context, actions.Request) (actions.Response, error)

// Run handles one job record. An error means the job was refused before it
// could be trusted or had already been taken, and no result is produced.
// Otherwise the returned bytes are the signed result, whatever its status.
func Run(ctx context.Context, c Config, record []byte, run Executor, now func() time.Time) ([]byte, error) {
	j, err := envelope.VerifyJob(record, c.JobKeys)
	if err != nil {
		return nil, fmt.Errorf("refused: %w", err)
	}
	if err := check(c, j, now()); err != nil {
		return nil, fmt.Errorf("refused: %w", err)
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
		Type: j.Type, StartedAt: now().UTC().Truncate(time.Second), Version: 1,
	}
	resp := execute(ctx, c, j, plain, run, &res)
	res.FinishedAt = now().UTC().Truncate(time.Second)
	res.ExitCode = resp.ExitCode

	body, err := encode(&resp)
	res.Truncated = resp.Truncated
	if err != nil {
		return nil, err
	}
	return envelope.SealResult(res, j.ResultKey, body, ed25519.NewKeyFromSeed(c.SignSeed))
}

// maxBody leaves room for base64 and the record around it (decision 122).
const maxBody = 3_500_000

// encode marshals the response, cutting output until it fits in maxBody.
func encode(r *actions.Response) ([]byte, error) {
	for {
		body, err := json.Marshal(r)
		if err != nil || len(body) <= maxBody {
			return body, err
		}
		if len(r.Stdout)+len(r.Stderr)+len(r.Error) == 0 {
			return nil, errors.New("response is over the size limit")
		}
		r.Stdout = r.Stdout[:len(r.Stdout)/2]
		r.Stderr = r.Stderr[:len(r.Stderr)/2]
		r.Error = r.Error[:len(r.Error)/2]
		r.Truncated = true
	}
}

func check(c Config, j envelope.Job, now time.Time) error {
	switch {
	case j.Tenant != c.Tenant || j.AgentID != c.AgentID:
		return errors.New("job is for another agent")
	case now.Before(j.NotBefore) || !now.Before(j.Expires):
		return errors.New("job is outside its validity window")
	case j.EnvelopeVersion != 1:
		return errors.New("unknown envelope version")
	case j.Lane != "executor" || j.Type != jobType || j.Target != nil:
		return fmt.Errorf("lane %q with type %q is not supported", j.Lane, j.Type)
	case !jobIDPattern.MatchString(j.JobID) || j.Attempt < 1:
		return errors.New("bad job id or attempt")
	case j.Limits.TimeoutSeconds < 1 || j.Limits.TimeoutSeconds > int(maxTimeout/time.Second):
		return errors.New("bad timeout")
	}
	return nil
}

func execute(ctx context.Context, c Config, j envelope.Job, plain []byte, run Executor, res *envelope.Result) actions.Response {
	fail := func(msg string) actions.Response {
		res.Status = "failed"
		return actions.Response{ExitCode: -1, Error: msg}
	}
	// run_as is not built yet. Never fall back to the agent's own rights.
	if j.Policy.RunAs != nil {
		reason := "user_switch_failed"
		res.Reason = &reason
		return fail("run_as is not supported by this build")
	}
	var req actions.Request
	if err := json.Unmarshal(plain, &req); err != nil {
		return fail("payload is not a valid request")
	}
	if !slices.Contains(c.AllowedActions, req.Action) {
		return fail(fmt.Sprintf("action %q is not allowed on this agent", req.Action))
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(j.Limits.TimeoutSeconds)*time.Second)
	defer cancel()
	resp, err := run(ctx, req)
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		res.Status, resp.ExitCode, resp.Error = "timed_out", -1, "job timed out"
	case err != nil:
		return fail("executor: " + err.Error())
	case resp.ExitCode == 0 && resp.Error == "":
		res.Status = "succeeded"
	default:
		res.Status = "failed"
	}
	return resp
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
