package appdeploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/yogzblr/imas/v2/internal/appdeploy/localact"
	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/appdeploy/tmpl"
	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// Step statuses in the report.
const (
	stSucceeded = "succeeded"
	stFailed    = "failed"
	stIgnored   = "ignored"
	stSkipped   = "skipped"
	stCancelled = "cancelled"
	stPlanned   = "planned"
)

// StepReport is one row of the result's steps.
type StepReport struct {
	Job        string `json:"job"`
	Step       string `json:"step"`
	Uses       string `json:"uses"`
	Status     string `json:"status"`
	Attempts   int    `json:"attempts"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error"`
	// Reason says why a step was skipped, or in plan mode why it may be. It
	// is empty for a step that was not reached.
	Reason string `json:"reason,omitempty"`
	// Index is the item's position, from 0, in a step with for_each.
	Index *int `json:"index,omitempty"`
	// Item is that item, in plan mode.
	Item string `json:"item,omitempty"`
	// Retries is the number of retries the step allows; plan mode shows it.
	Retries int `json:"retries,omitempty"`
	// Plan is what the step would change, in plan mode.
	Plan string `json:"plan,omitempty"`
}

// Report is the sealed output of an appdeploy job.
type Report struct {
	Workflow string         `json:"workflow"`
	Mode     string         `json:"mode,omitempty"`
	Layers   [][]string     `json:"layers"`
	Steps    []StepReport   `json:"steps"`
	Outputs  map[string]any `json:"outputs"`
	// order lists output keys by completion, for truncation.
	order []string
}

// Options are what the payload and the agent give the engine.
type Options struct {
	Mode        string // "run" or "plan"
	Workflow    string
	Parallelism int
	Params      map[string]any
	Secrets     map[string]string
	// Allowed is the agent's allowlist; every step's action must be in it.
	Allowed []string
	// WorkDir is the job's directory, for temporary files.
	WorkDir string
	Log     *joblog.Logger
	Mask    *secret.Masker
	// Environ is the minimal environment for child processes.
	Environ []string
}

// Engine runs one prepared bundle.
type engine struct {
	o      Options
	dir    string
	man    *Manifest
	wf     *Workflow
	name   string
	layers [][]*Job
	render *tmpl.Renderer
	// renderPS renders the strings of a step that PowerShell reads.
	renderPS *tmpl.Renderer
	params   map[string]any
	env      map[string]string
	reg      registry.Env
	rootDir  *os.Root

	mu    sync.Mutex
	steps map[string]any // outputs as templates see them
	rep   *Report
	// rows holds each step's report rows: one, or one per item. They are
	// put into the report, in the order of order, when the walk ends.
	rows  map[stepKey][]StepReport
	order []stepKey
	// total counts rows, to bound what for_each adds.
	total int
	// skipped holds the jobs that were skipped.
	skipped map[string]bool
	secrets []string
}

// Execute checks the bundle in dir and either runs its workflow or, in plan
// mode, shows what it would do. The report is returned even on failure, with
// the error that stopped it.
func Execute(ctx context.Context, dir string, o Options) (*Report, error) {
	if o.Mask == nil {
		o.Mask = &secret.Masker{}
	}
	e := &engine{o: o, dir: dir, rows: map[stepKey][]StepReport{}, steps: map[string]any{}, skipped: map[string]bool{}}
	// The bundle directory must not stay open on any path: Windows cannot
	// remove a directory that has an open handle.
	defer func() {
		if e.rootDir != nil {
			e.rootDir.Close()
		}
	}()
	if err := e.prepare(); err != nil {
		return nil, errors.New(clip(o.Mask.String(err.Error())))
	}
	if o.Mode == "plan" {
		return e.plan(ctx)
	}
	return e.run(ctx)
}

func (e *engine) prepare() (err error) {
	if e.man, err = LoadManifest(e.dir); err != nil {
		return err
	}
	if e.rootDir, err = os.OpenRoot(e.dir); err != nil {
		return err
	}
	var file string
	if e.name, file, err = e.man.ResolveWorkflow(e.o.Workflow); err != nil {
		return err
	}
	given := maps.Clone(e.o.Params)
	if given == nil {
		given = map[string]any{}
	}
	for name, v := range e.o.Secrets {
		if _, dup := given[name]; dup {
			return fmt.Errorf("appdeploy: %q is given as a parameter and as a secret", name)
		}
		given[name] = v
		e.secrets = append(e.secrets, v)
	}
	e.o.Mask.Add(e.secrets...)
	if e.params, err = e.man.BindParams(given); err != nil {
		return err
	}
	// A secret declared with a default is still a secret if given as one.
	for name := range e.o.Secrets {
		if spec, ok := e.man.Params[name]; !ok || spec.Type != "string" {
			return fmt.Errorf("appdeploy: secret %q must be declared as a string parameter", name)
		}
	}
	e.env = map[string]string{}
	for _, kv := range e.o.Environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			e.env[k] = v
		}
	}
	e.reg = registry.Env{ManifestDir: e.dir, WorkDir: e.o.WorkDir, Environ: e.o.Environ, Log: e.o.Log, Mask: e.o.Mask, Trees: &registry.Trees{}}
	if e.render, err = tmpl.NewRenderer(e.man.Alternative(), e.readBundleFile); err != nil {
		return err
	}
	if e.renderPS, err = e.render.PowerShell(); err != nil {
		return err
	}
	data, err := e.rootDir.ReadFile(file)
	if err != nil {
		return errors.New("appdeploy: workflow file cannot be read")
	}
	if e.wf, err = e.loadWorkflow(string(data)); err != nil {
		return err
	}
	if e.layers, err = e.wf.Layers(); err != nil {
		return err
	}
	return e.checkSteps()
}

// readBundleFile serves file_content: a file inside the bundle only.
func (e *engine) readBundleFile(name string) ([]byte, error) {
	return e.rootDir.ReadFile(strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "./"))
}

// context builds what templates see. steps is nil before the workflow runs.
// The values are copies.
func (e *engine) context(steps map[string]any) map[string]any {
	params := make(map[string]any, len(e.params))
	for k, v := range e.params {
		params[k] = clone(v)
	}
	env := make(map[string]any, len(e.env))
	for k, v := range e.env {
		env[k] = v
	}
	ctx := map[string]any{"params": params, "manifest_dir": e.dir, "env": env}
	if steps != nil {
		ctx["steps"] = steps
	}
	return ctx
}

// checkSteps finds unknown actions and bad "with" fields before any step runs.
func (e *engine) checkSteps() error {
	for _, j := range e.wf.Jobs {
		for _, s := range j.Steps {
			a, err := registry.Get(s.Uses, e.o.Allowed)
			if err != nil {
				return e.o.Mask.Error(fmt.Errorf("appdeploy: job %q: step %q: %w", j.Name, s.Name, err))
			}
			if err := a.Check(s.With); err != nil {
				return e.o.Mask.Error(fmt.Errorf("appdeploy: job %q: step %q: %s: %w", j.Name, s.Name, s.Uses, err))
			}
		}
	}
	return nil
}

// stepKey names a step: job and step name.
type stepKey [2]string

func (e *engine) newReport() {
	e.rep = &Report{Workflow: e.name, Mode: e.o.Mode, Outputs: map[string]any{}}
	for _, layer := range e.layers {
		names := make([]string, len(layer))
		for i, j := range layer {
			names[i] = j.Name
			for _, s := range j.Steps {
				k := stepKey{j.Name, s.Name}
				e.order = append(e.order, k)
				e.rows[k] = []StepReport{{Job: j.Name, Step: s.Name, Uses: s.Uses, Status: stSkipped, Retries: s.Retries}}
				e.total++
			}
		}
		e.rep.Layers = append(e.rep.Layers, names)
	}
}

// finish puts the rows into the report.
func (e *engine) finish() *Report {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rep.Steps = nil
	for _, k := range e.order {
		e.rep.Steps = append(e.rep.Steps, e.rows[k]...)
	}
	return e.rep
}

// set changes row i of a step.
func (e *engine) set(j *Job, s *Step, i int, f func(*StepReport)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	f(&e.rows[stepKey{j.Name, s.Name}][i])
}

// expand turns a step's one row into one per item, all not yet reached.
func (e *engine) expand(j *Job, s *Step, n int) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.total+n-1 > maxSteps {
		return errors.New("for_each: too many steps")
	}
	e.total += n - 1
	k := stepKey{j.Name, s.Name}
	rows := make([]StepReport, n)
	for i := range rows {
		rows[i] = e.rows[k][0]
		rows[i].Index = &i
	}
	e.rows[k] = rows
	return nil
}

// skipStep marks a row skipped by a condition, and logs it.
func (e *engine) skipStep(j *Job, s *Step, i int, reason string) {
	var label string
	e.set(j, s, i, func(r *StepReport) {
		r.Status, r.Reason = stSkipped, reason
		label = stepLabel(s.Name, r.Index)
	})
	e.o.Log.Log(joblog.Event{Scope: joblog.ScopeStep, Phase: joblog.Skipped, Job: j.Name, Step: label, Uses: s.Uses})
}

// stepLabel names one run of a step in logs and errors.
func stepLabel(name string, index *int) string {
	if index == nil {
		return name
	}
	return fmt.Sprintf("%s[%d]", name, *index)
}

// skippedNeed returns a job that j needs and that was skipped, or "".
func (e *engine) skippedNeed(j *Job) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, n := range j.Needs {
		if e.skipped[n] {
			return n
		}
	}
	return ""
}

// skipJob marks a job and all its steps skipped.
func (e *engine) skipJob(j *Job, reason string) {
	e.mu.Lock()
	e.skipped[j.Name] = true
	for _, s := range j.Steps {
		e.rows[stepKey{j.Name, s.Name}][0].Reason = reason
	}
	e.mu.Unlock()
	e.o.Log.Log(joblog.Event{Scope: joblog.ScopeJob, Phase: joblog.Skipped, Job: j.Name})
}

// needReason and jobWhenFalse are why a job's steps are skipped.
func needReason(job string) string { return fmt.Sprintf("needs job %q, which was skipped", job) }

const (
	jobWhenFalse  = "the job's when is false"
	whenFalse     = "when is false"
	emptyList     = "the for_each list is empty"
	unsetListText = "for_each: steps.%s is not set, because its step was skipped"
)

func (e *engine) run(ctx context.Context) (*Report, error) {
	e.newReport()
	e.o.Log.Log(joblog.Event{Scope: joblog.ScopeRun, Phase: joblog.Started})
	start := time.Now()
	var runErr error
	for i, layer := range e.layers {
		e.o.Log.Log(joblog.Event{Scope: joblog.ScopeLayer, Phase: joblog.Started, Layer: i + 1})
		g, gctx := errgroup.WithContext(ctx)
		if e.o.Parallelism > 0 {
			g.SetLimit(e.o.Parallelism)
		}
		for _, j := range layer {
			g.Go(func() error { return e.runJob(gctx, j) })
		}
		err := g.Wait()
		phase := joblog.Completed
		if err != nil {
			phase = joblog.Failed
		}
		e.o.Log.Log(joblog.Event{Scope: joblog.ScopeLayer, Phase: phase, Layer: i + 1, Err: err})
		if err != nil {
			runErr = err
			break
		}
		if ctx.Err() != nil {
			runErr = errors.New("appdeploy: stopped")
			break
		}
	}
	phase := joblog.Completed
	if runErr != nil {
		phase = joblog.Failed
	}
	e.o.Log.Log(joblog.Event{Scope: joblog.ScopeRun, Phase: phase, Duration: time.Since(start), Err: runErr})
	return e.finish(), runErr
}

func (e *engine) runJob(ctx context.Context, j *Job) error {
	if ctx.Err() != nil {
		return errors.New("appdeploy: cancelled")
	}
	// A job runs only if every job it needs did, then only if its when holds.
	if n := e.skippedNeed(j); n != "" {
		e.skipJob(j, needReason(n))
		return nil
	}
	ok, err := e.when(j.When, nil)
	if err != nil {
		return e.fail(j, &j.Steps[0], 0, 0, 0, fmt.Errorf("the job's %w", err))
	}
	if !ok {
		e.skipJob(j, jobWhenFalse)
		return nil
	}
	start := time.Now()
	e.o.Log.Log(joblog.Event{Scope: joblog.ScopeJob, Phase: joblog.Started, Job: j.Name})
	for i := range j.Steps {
		if err = ctx.Err(); err != nil {
			err = errors.New("appdeploy: cancelled")
			break
		}
		if err = e.runStep(ctx, j, &j.Steps[i]); err != nil {
			break
		}
	}
	phase := joblog.Completed
	if err != nil {
		phase = joblog.Failed
	}
	e.o.Log.Log(joblog.Event{Scope: joblog.ScopeJob, Phase: phase, Job: j.Name, Duration: time.Since(start), Err: err})
	return err
}

// runStep runs a step: once, or once per item of its for_each, in order. An
// error from when or for_each fails the job even with ignore_errors, which is
// about the action: neither says that the step should be passed over.
func (e *engine) runStep(ctx context.Context, j *Job, s *Step) error {
	if s.ForEach == "" {
		ok, err := e.when(s.When, nil)
		if err != nil {
			return e.fail(j, s, 0, 0, 0, err)
		}
		if !ok {
			e.skipStep(j, s, 0, whenFalse)
			return nil
		}
		stdout, stored, err := e.runOnce(ctx, j, s, 0, nil)
		if stored && s.Output != "" {
			e.store(s.Output, stdout)
		}
		return err
	}

	list, unset, err := e.items(s.ForEach)
	if err != nil {
		return e.fail(j, s, 0, 0, 0, err)
	}
	if unset != "" {
		e.skipStep(j, s, 0, fmt.Sprintf(unsetListText, unset))
		return nil
	}
	var outputs []string
	if len(list) == 0 {
		e.skipStep(j, s, 0, emptyList)
	} else if err := e.expand(j, s, len(list)); err != nil {
		return e.fail(j, s, 0, 0, 0, err)
	}
	for i, v := range list {
		if ctx.Err() != nil {
			return errors.New("appdeploy: cancelled")
		}
		item := map[string]any{"item": v}
		ok, err := e.when(s.When, item)
		if err != nil {
			return e.fail(j, s, i, 0, 0, err)
		}
		if !ok {
			e.skipStep(j, s, i, whenFalse)
			continue
		}
		stdout, stored, err := e.runOnce(ctx, j, s, i, item)
		if err != nil {
			return err
		}
		if stored {
			outputs = append(outputs, stdout)
		}
	}
	// The output is a list, one entry per item that ran, even if none did.
	if s.Output != "" {
		e.storeList(s.Output, outputs)
	}
	return nil
}

// runOnce runs the action of a step, with its retries, and reports row i. It
// returns the output and whether the step has one.
func (e *engine) runOnce(ctx context.Context, j *Job, s *Step, i int, item map[string]any) (string, bool, error) {
	// Every run of a step is held to the allowlist.
	a, err := registry.Get(s.Uses, e.o.Allowed)
	if err != nil {
		return "", false, e.fail(j, s, i, 0, 0, err)
	}
	var index *int
	if item != nil {
		index = &i
	}
	ev := joblog.Event{Scope: joblog.ScopeStep, Job: j.Name, Step: stepLabel(s.Name, index), Uses: s.Uses}
	started := ev
	started.Phase = joblog.Started
	e.o.Log.Log(started)
	begin := time.Now()

	var out registry.Output
	attempts := 0
	for {
		attempts++
		with, rerr := e.renderWith(s, item)
		if rerr == nil {
			actx, cancel := ctx, context.CancelFunc(func() {})
			if s.timeout > 0 {
				actx, cancel = context.WithTimeout(ctx, s.timeout)
			}
			out, err = a.Run(localact.WithRendering(actx, e.rendering(item)), e.reg, with)
			timedOut := actx.Err() != nil && ctx.Err() == nil
			cancel()
			if err != nil && timedOut {
				err = fmt.Errorf("step timed out after %s", s.timeout)
			}
		} else {
			err = rerr
		}
		if err == nil {
			break
		}
		if ctx.Err() != nil || attempts > s.Retries || rerr != nil {
			break
		}
		retry := ev
		retry.Phase, retry.Try, retry.Err = joblog.Retry, attempts, e.o.Mask.Error(err)
		e.o.Log.Log(retry)
		if serr := sleep(ctx, s.retryDelay); serr != nil {
			break
		}
	}
	took := time.Since(begin)
	stored := err == nil || s.IgnoreErrors
	if err == nil {
		e.set(j, s, i, func(r *StepReport) { r.Status, r.Attempts, r.DurationMS = stSucceeded, attempts, took.Milliseconds() })
		done := ev
		done.Phase, done.Try, done.Duration = joblog.Completed, attempts, took
		e.o.Log.Log(done)
		return out.Stdout, stored, nil
	}
	if ctx.Err() != nil {
		e.set(j, s, i, func(r *StepReport) { r.Status, r.Attempts, r.DurationMS = stCancelled, attempts, took.Milliseconds() })
		return out.Stdout, stored, errors.New("appdeploy: cancelled")
	}
	if s.IgnoreErrors {
		msg := e.errText(s, err)
		e.set(j, s, i, func(r *StepReport) {
			r.Status, r.Attempts, r.DurationMS, r.Error = stIgnored, attempts, took.Milliseconds(), msg
		})
		ign := ev
		ign.Phase, ign.Try, ign.Duration, ign.Err = joblog.Ignored, attempts, took, errors.New(msg)
		e.o.Log.Log(ign)
		return out.Stdout, stored, nil
	}
	return out.Stdout, false, e.fail(j, s, i, attempts, took, err)
}

// sleep waits for d or the end of ctx.
func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// maxErrText bounds an error's text. It is applied to masked text only.
const maxErrText = 2000

func clip(s string) string {
	if len(s) > maxErrText {
		return s[:maxErrText] + "..."
	}
	return s
}

// errText forms "<component>: <action>: <detail>" and masks it.
func (e *engine) errText(s *Step, err error) string {
	msg := clip(e.o.Mask.String(err.Error()))
	if strings.HasPrefix(msg, "appdeploy: ") || strings.HasPrefix(msg, s.Uses+": ") {
		return msg
	}
	return "appdeploy: " + s.Uses + ": " + msg
}

func (e *engine) fail(j *Job, s *Step, i, attempts int, took time.Duration, err error) error {
	msg := e.errText(s, err)
	var label string
	e.set(j, s, i, func(r *StepReport) {
		r.Status, r.Attempts, r.DurationMS, r.Error = stFailed, attempts, took.Milliseconds(), msg
		label = stepLabel(s.Name, r.Index)
	})
	f := joblog.Event{Scope: joblog.ScopeStep, Phase: joblog.Failed, Job: j.Name, Step: label, Uses: s.Uses, Try: attempts, Duration: took, Err: errors.New(msg)}
	e.o.Log.Log(f)
	return fmt.Errorf("job %q: step %q: %s", j.Name, label, msg)
}

// store records a step output. JSON objects and arrays are parsed so that
// steps.<key>.<field> works; anything else stays text. It is data: no later
// pass renders it.
func (e *engine) store(key, stdout string) {
	v := parseOutput(stdout)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.steps[key] = v
	e.rep.Outputs[key] = e.o.Mask.String(stdout)
	e.rep.order = append(e.rep.order, key)
}

// storeList records the output of a step with for_each.
func (e *engine) storeList(key string, stdouts []string) {
	values, shown := make([]any, len(stdouts)), make([]string, len(stdouts))
	for i, s := range stdouts {
		values[i], shown[i] = parseOutput(s), e.o.Mask.String(s)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.steps[key] = values
	e.rep.Outputs[key] = shown
	e.rep.order = append(e.rep.order, key)
}

func parseOutput(stdout string) any {
	var v any = stdout
	if t := strings.TrimSpace(stdout); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		var parsed any
		if tmpl.UnmarshalJSON([]byte(t), &parsed) == nil {
			v = parsed
		}
	}
	return v
}

func (e *engine) snapshot() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	return clone(e.steps).(map[string]any)
}

// renderWith renders every string in a step's with, with the outputs so far.
// item holds "item" in a repeated step and is empty otherwise.
func (e *engine) renderWith(s *Step, item map[string]any) (map[string]any, error) {
	ctx := e.context(e.snapshot())
	for k, v := range item {
		ctx[k] = clone(v)
	}
	r := e.render
	if powerShellStep(s.Uses, runtime.GOOS) {
		r = e.renderPS
	}
	v, err := e.renderValue(r, s.With, ctx)
	if err != nil {
		return nil, e.o.Mask.Error(err)
	}
	m, _ := v.(map[string]any)
	return m, nil
}

// powerShellStep says whether a step's strings are read by PowerShell.
func powerShellStep(uses, goos string) bool {
	return uses == "windows_shell" || (uses == "shell" && goos == "windows")
}

func (e *engine) renderValue(r *tmpl.Renderer, v any, ctx map[string]any) (any, error) {
	switch x := v.(type) {
	case string:
		return r.Render(x, ctx)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e2 := range x {
			key, err := r.Render(k, ctx)
			if err != nil {
				return nil, err
			}
			// Two keys rendering to one would let a value replace a sibling.
			if _, dup := out[key]; dup {
				return nil, errors.New("appdeploy: two keys of a map in with render to the same text")
			}
			rv, err := e.renderValue(r, e2, ctx)
			if err != nil {
				return nil, err
			}
			out[key] = rv
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, e2 := range x {
			rv, err := e.renderValue(r, e2, ctx)
			if err != nil {
				return nil, err
			}
			out[i] = rv
		}
		return out, nil
	}
	return v, nil
}

// Marshal encodes the report, dropping the oldest step output until it fits
// in limit bytes. truncated says whether any was dropped.
func (r *Report) Marshal(limit int) (data []byte, truncated bool, err error) {
	for {
		data, err = json.Marshal(r)
		if err != nil || len(data) <= limit || len(r.order) == 0 {
			return data, truncated, err
		}
		oldest := r.order[0]
		r.order = r.order[1:]
		delete(r.Outputs, oldest)
		truncated = true
	}
}

// rendering is what the template action renders files with: the workflow's
// delimiters and filters, the same context as a step's with, and vars.
func (e *engine) rendering(item map[string]any) localact.Rendering {
	return localact.Rendering{Render: func(text string, vars map[string]any) (string, error) {
		ctx := e.context(e.snapshot())
		for k, v := range item {
			ctx[k] = clone(v)
		}
		if vars == nil {
			vars = map[string]any{}
		}
		ctx["vars"] = vars
		out, err := e.render.Render(text, ctx)
		return out, e.o.Mask.Error(err)
	}}
}
