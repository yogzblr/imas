package appdeploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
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
	o       Options
	dir     string
	man     *Manifest
	wf      *Workflow
	name    string
	layers  [][]*Job
	render  *tmpl.Renderer
	params  map[string]any
	env     map[string]string
	reg     registry.Env
	rootDir *os.Root

	mu      sync.Mutex
	steps   map[string]any // outputs as templates see them
	rep     *Report
	rows    map[[2]string]int
	secrets []string
}

// Execute checks the bundle in dir and either runs its workflow or, in plan
// mode, shows what it would do. The report is returned even on failure, with
// the error that stopped it.
func Execute(ctx context.Context, dir string, o Options) (*Report, error) {
	if o.Mask == nil {
		o.Mask = &secret.Masker{}
	}
	e := &engine{o: o, dir: dir, rows: map[[2]string]int{}, steps: map[string]any{}}
	// The bundle directory must not stay open on any path: Windows cannot
	// remove a directory that has an open handle.
	defer func() {
		if e.rootDir != nil {
			e.rootDir.Close()
		}
	}()
	if err := e.prepare(); err != nil {
		return nil, o.Mask.Error(err)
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
	data, err := e.rootDir.ReadFile(file)
	if err != nil {
		return errors.New("appdeploy: workflow file cannot be read")
	}
	text, err := e.render.RenderLater(string(data), e.context(nil), e.keeper())
	if err != nil {
		return fmt.Errorf("appdeploy: workflow: %w", err)
	}
	if e.wf, err = ParseWorkflow(text); err != nil {
		return err
	}
	if e.layers, err = e.wf.Layers(); err != nil {
		return err
	}
	if err := e.checkTagsOutsideWith(); err != nil {
		return err
	}
	return e.checkSteps()
}

// readBundleFile serves file_content: a file inside the bundle only.
func (e *engine) readBundleFile(name string) ([]byte, error) {
	return e.rootDir.ReadFile(strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "./"))
}

// context builds what templates see. steps is nil in the first pass.
func (e *engine) context(steps map[string]any) map[string]any {
	params := make(map[string]any, len(e.params))
	for k, v := range e.params {
		params[k] = v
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

// plainText is what the first pass may write into the workflow text: it cannot
// change the YAML around it and holds no template delimiter.
var plainText = regexp.MustCompile(`^[A-Za-z0-9_./+~][A-Za-z0-9_./:=+~@ -]*$`)

func yamlSafe(s string) bool {
	return plainText.MatchString(s) && !strings.Contains(s, ": ") && !strings.HasSuffix(s, " ") && !strings.HasSuffix(s, ":")
}

// keeper decides which tags wait for the second pass: those that use steps,
// any secret, and any value that is not plain text. Such a value in the first
// pass could turn into YAML structure or into a template.
func (e *engine) keeper() func(string) bool {
	unsafe := map[string]bool{}
	for name, v := range e.params {
		if _, isSecret := e.o.Secrets[name]; isSecret || !safeValue(v) {
			unsafe[name] = true
		}
	}
	var res []*regexp.Regexp
	for _, name := range slices.Sorted(maps.Keys(unsafe)) {
		n := regexp.QuoteMeta(name)
		res = append(res, regexp.MustCompile(`\bparams\s*(\.\s*`+n+`\b|\[\s*['"]`+n+`['"]\s*\])`))
	}
	whole := regexp.MustCompile(`\bparams\b(\s*[^.\[\s]|\s*$)`)
	unsafeAny := len(unsafe) > 0
	unsafeVars := regexp.MustCompile(`\b(manifest_dir|env)\b`)
	unsafeEnv := !yamlSafe(e.dir)
	for _, v := range e.env {
		if !yamlSafe(v) {
			unsafeEnv = true
		}
	}
	return func(inner string) bool {
		if tmpl.StepsRef.MatchString(inner) {
			return true
		}
		if unsafeEnv && unsafeVars.MatchString(inner) {
			return true
		}
		if unsafeAny && whole.MatchString(inner) {
			return true
		}
		for _, re := range res {
			if re.MatchString(inner) {
				return true
			}
		}
		return false
	}
}

func safeValue(v any) bool {
	switch x := v.(type) {
	case string:
		return yamlSafe(x)
	case []any:
		for _, i := range x {
			if !safeValue(i) {
				return false
			}
		}
	}
	return true
}

// checkTagsOutsideWith refuses a kept tag anywhere but in a step's with: no
// second pass would ever fill it in.
func (e *engine) checkTagsOutsideWith() error {
	bad := func(what, s string) error {
		if e.render.HasDelimiters(s) {
			return fmt.Errorf("appdeploy: workflow: %s uses steps, a secret or a value that is not plain text; that is only allowed in a step's with", what)
		}
		return nil
	}
	for _, j := range e.wf.Jobs {
		if err := bad("job name", j.Name); err != nil {
			return err
		}
		for _, n := range j.Needs {
			if err := bad("needs", n); err != nil {
				return err
			}
		}
		for _, s := range j.Steps {
			for what, v := range map[string]string{"step name": s.Name, "uses": s.Uses, "output": s.Output, "retry_delay": s.RetryDelay, "timeout": s.Timeout} {
				if err := bad(what, v); err != nil {
					return err
				}
			}
		}
	}
	return nil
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

func (e *engine) newReport() {
	e.rep = &Report{Workflow: e.name, Mode: e.o.Mode, Outputs: map[string]any{}}
	for _, layer := range e.layers {
		names := make([]string, len(layer))
		for i, j := range layer {
			names[i] = j.Name
			for _, s := range j.Steps {
				e.rows[[2]string{j.Name, s.Name}] = len(e.rep.Steps)
				e.rep.Steps = append(e.rep.Steps, StepReport{Job: j.Name, Step: s.Name, Uses: s.Uses, Status: stSkipped, Retries: s.Retries})
			}
		}
		e.rep.Layers = append(e.rep.Layers, names)
	}
}

func (e *engine) set(j *Job, s *Step, f func(*StepReport)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	f(&e.rep.Steps[e.rows[[2]string{j.Name, s.Name}]])
}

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
	return e.rep, runErr
}

func (e *engine) runJob(ctx context.Context, j *Job) error {
	start := time.Now()
	e.o.Log.Log(joblog.Event{Scope: joblog.ScopeJob, Phase: joblog.Started, Job: j.Name})
	var err error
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

func (e *engine) runStep(ctx context.Context, j *Job, s *Step) error {
	a, err := registry.Get(s.Uses, e.o.Allowed)
	if err != nil {
		return e.fail(j, s, 0, 0, err)
	}
	ev := joblog.Event{Scope: joblog.ScopeStep, Job: j.Name, Step: s.Name, Uses: s.Uses}
	started := ev
	started.Phase = joblog.Started
	e.o.Log.Log(started)
	begin := time.Now()

	var out registry.Output
	attempts := 0
	for {
		attempts++
		with, rerr := e.renderWith(s.With)
		if rerr == nil {
			actx, cancel := ctx, context.CancelFunc(func() {})
			if s.timeout > 0 {
				actx, cancel = context.WithTimeout(ctx, s.timeout)
			}
			out, err = a.Run(localact.WithRendering(actx, e.rendering()), e.reg, with)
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
	if s.Output != "" && (err == nil || s.IgnoreErrors) {
		e.store(s.Output, out.Stdout)
	}
	if err == nil {
		e.set(j, s, func(r *StepReport) { r.Status, r.Attempts, r.DurationMS = stSucceeded, attempts, took.Milliseconds() })
		done := ev
		done.Phase, done.Try, done.Duration = joblog.Completed, attempts, took
		e.o.Log.Log(done)
		return nil
	}
	if ctx.Err() != nil {
		e.set(j, s, func(r *StepReport) { r.Status, r.Attempts, r.DurationMS = stCancelled, attempts, took.Milliseconds() })
		return errors.New("appdeploy: cancelled")
	}
	if s.IgnoreErrors {
		msg := e.errText(s, err)
		e.set(j, s, func(r *StepReport) {
			r.Status, r.Attempts, r.DurationMS, r.Error = stIgnored, attempts, took.Milliseconds(), msg
		})
		ign := ev
		ign.Phase, ign.Try, ign.Duration, ign.Err = joblog.Ignored, attempts, took, errors.New(msg)
		e.o.Log.Log(ign)
		return nil
	}
	return e.fail(j, s, attempts, took, err)
}

// errText forms "<component>: <action>: <detail>" and masks it.
func (e *engine) errText(s *Step, err error) string {
	msg := e.o.Mask.String(err.Error())
	if strings.HasPrefix(msg, "appdeploy: ") || strings.HasPrefix(msg, s.Uses+": ") {
		return msg
	}
	return "appdeploy: " + s.Uses + ": " + msg
}

func (e *engine) fail(j *Job, s *Step, attempts int, took time.Duration, err error) error {
	msg := e.errText(s, err)
	e.set(j, s, func(r *StepReport) {
		r.Status, r.Attempts, r.DurationMS, r.Error = stFailed, attempts, took.Milliseconds(), msg
	})
	f := joblog.Event{Scope: joblog.ScopeStep, Phase: joblog.Failed, Job: j.Name, Step: s.Name, Uses: s.Uses, Try: attempts, Duration: took, Err: errors.New(msg)}
	e.o.Log.Log(f)
	return fmt.Errorf("job %q: step %q: %s", j.Name, s.Name, msg)
}

// store records a step output. JSON objects and arrays are parsed so that
// steps.<key>.<field> works; anything else stays text. It is data: no later
// pass renders it.
func (e *engine) store(key, stdout string) {
	var v any = stdout
	if t := strings.TrimSpace(stdout); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		var parsed any
		if tmpl.UnmarshalJSON([]byte(t), &parsed) == nil {
			v = parsed
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.steps[key] = v
	e.rep.Outputs[key] = e.o.Mask.String(stdout)
	e.rep.order = append(e.rep.order, key)
}

func (e *engine) snapshot() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	return maps.Clone(e.steps)
}

// renderWith renders every string in a step's with, with the outputs so far.
func (e *engine) renderWith(with map[string]any) (map[string]any, error) {
	ctx := e.context(e.snapshot())
	v, err := e.renderValue(with, ctx)
	if err != nil {
		return nil, e.o.Mask.Error(err)
	}
	m, _ := v.(map[string]any)
	return m, nil
}

func (e *engine) renderValue(v any, ctx map[string]any) (any, error) {
	switch x := v.(type) {
	case string:
		return e.render.Render(x, ctx)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e2 := range x {
			r, err := e.renderValue(e2, ctx)
			if err != nil {
				return nil, err
			}
			out[k] = r
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, e2 := range x {
			r, err := e.renderValue(e2, ctx)
			if err != nil {
				return nil, err
			}
			out[i] = r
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
func (e *engine) rendering() localact.Rendering {
	return localact.Rendering{Render: func(text string, vars map[string]any) (string, error) {
		ctx := e.context(e.snapshot())
		if vars == nil {
			vars = map[string]any{}
		}
		ctx["vars"] = vars
		out, err := e.render.Render(text, ctx)
		return out, e.o.Mask.Error(err)
	}}
}
