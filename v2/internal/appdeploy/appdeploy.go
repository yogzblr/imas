// Package appdeploy runs app deploy workflows in the agent's child process
// (step 8a and the plan walk of 8d). The remote and kube actions register from
// their own packages; the local ones are in package local.
package appdeploy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/appdeploy/tmpl"
	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// Payload is the appdeploy job payload (schemas/appdeploy.json).
type Payload struct {
	Mode        string            `json:"mode"`
	Workflow    string            `json:"workflow,omitempty"`
	Parallelism int               `json:"parallelism,omitempty"`
	Bundle      BundleSpec        `json:"bundle"`
	SHA256      string            `json:"sha256,omitempty"`
	Params      map[string]any    `json:"params,omitempty"`
	Secrets     map[string]string `json:"secrets,omitempty"`
}

func init() { actions.Register(actions.AppDeploy, Run) }

// logOutput is where the JSON job log goes: the child's standard error, which
// the agent passes on. Tests replace it.
var logOutput = os.Stderr

// Run is the action for a job of type appdeploy.
func Run(ctx context.Context, req actions.Request) actions.Response {
	var p Payload
	if err := actions.Decode(req.With, &p); err != nil {
		return actions.Fail(errors.New("appdeploy: payload: " + err.Error()))
	}
	mask := &secret.Masker{}
	for _, v := range p.Secrets {
		mask.Add(v)
	}
	log := joblog.New(logOutput, req.Job.ID, req.Job.Attempt, mask)
	return RunPayload(ctx, p, req.Job, log, mask, &Fetcher{})
}

// RunPayload does the work of Run with its parts given, so tests can supply a
// fetcher and a logger.
func RunPayload(ctx context.Context, p Payload, job actions.Job, log *joblog.Logger, mask *secret.Masker, f *Fetcher) actions.Response {
	fail := func(err error) actions.Response { return actions.Fail(mask.Error(err)) }
	if p.Mode != "run" && p.Mode != "plan" {
		return fail(errors.New("appdeploy: mode must be run or plan"))
	}
	// Params from JSON carry json.Number; the engine wants integers.
	params := map[string]any{}
	for k, v := range p.Params {
		params[k] = tmpl.Numbers(v)
	}

	jobDir := job.Dir
	if jobDir == "" {
		d, err := os.MkdirTemp("", "imas-appdeploy-")
		if err != nil {
			return fail(errors.New("appdeploy: cannot create the job directory"))
		}
		jobDir = d
		defer os.RemoveAll(d)
	}
	bundle, work, tmp := filepath.Join(jobDir, "bundle"), filepath.Join(jobDir, "work"), filepath.Join(jobDir, "tmp")
	for _, d := range []string{bundle, work, tmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fail(errors.New("appdeploy: cannot create the job directory"))
		}
	}
	dir, err := f.Unpack(ctx, p.Bundle, p.SHA256, bundle)
	if err != nil {
		return fail(err)
	}
	rep, err := Execute(ctx, dir, Options{
		Mode: p.Mode, Workflow: p.Workflow, Parallelism: p.Parallelism,
		Params: params, Secrets: p.Secrets, Allowed: job.Allowed,
		WorkDir: work, Log: log, Mask: mask, Environ: minimalEnv(tmp),
	})
	resp := actions.Response{}
	if rep != nil {
		body, truncated, merr := rep.Marshal(actions.MaxOutput)
		if merr != nil {
			return fail(fmt.Errorf("appdeploy: result: %w", merr))
		}
		resp.Output, resp.Truncated = body, truncated
	}
	if err != nil {
		resp.ExitCode, resp.Error = 1, mask.String(err.Error())
	}
	return resp
}

// minimalEnv is the environment of every process a step starts. It holds what
// programs need to run and nothing of the agent's own settings.
func minimalEnv(tmp string) []string {
	keep := []string{"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TZ"}
	if runtime.GOOS == "windows" {
		keep = []string{"PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "USERPROFILE", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "COMPUTERNAME", "USERNAME",
			// Without it every PowerShell step rebuilds its module cache
			// (see agent.ChildEnv).
			"PSMODULEANALYSISCACHEPATH"}
	}
	var env []string
	for _, k := range keep {
		for _, kv := range os.Environ() {
			name, _, _ := strings.Cut(kv, "=")
			if strings.EqualFold(name, k) {
				env = append(env, kv)
				break
			}
		}
	}
	return append(env, "TMPDIR="+tmp, "TMP="+tmp, "TEMP="+tmp)
}
