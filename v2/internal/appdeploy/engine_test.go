package appdeploy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// ---- fake actions, registered once ----

type fake struct {
	check func(map[string]any) error
	run   func(context.Context, registry.Env, map[string]any) (registry.Output, error)
	plan  func(context.Context, registry.Env, map[string]any) (string, error)
}

func (f fake) Check(w map[string]any) error {
	if f.check != nil {
		return f.check(w)
	}
	return nil
}

func (f fake) Run(ctx context.Context, e registry.Env, w map[string]any) (registry.Output, error) {
	return f.run(ctx, e, w)
}

type planningFake struct{ fake }

func (p planningFake) Plan(ctx context.Context, e registry.Env, w map[string]any) (string, error) {
	return p.plan(ctx, e, w)
}

var rec struct {
	mu     sync.Mutex
	events []string
	tries  map[string]int
	cur    atomic.Int32
	peak   atomic.Int32
	gate   sync.Map
}

func record(s string) {
	rec.mu.Lock()
	rec.events = append(rec.events, s)
	rec.mu.Unlock()
}

func resetRec() {
	rec.mu.Lock()
	rec.events, rec.tries = nil, map[string]int{}
	rec.mu.Unlock()
	rec.cur.Store(0)
	rec.peak.Store(0)
}

func str(w map[string]any, k string) string { s, _ := w[k].(string); return s }

var testAllowed = []string{"t-echo", "t-fail", "t-flaky", "t-block", "t-conc", "t-plan", "t-strict", "t-sleep", "t-failwhen"}

func init() {
	registry.Register("t-echo", fake{run: func(_ context.Context, _ registry.Env, w map[string]any) (registry.Output, error) {
		record("echo:" + str(w, "text"))
		return registry.Output{Stdout: str(w, "text")}, nil
	}})
	registry.Register("t-fail", fake{run: func(_ context.Context, _ registry.Env, w map[string]any) (registry.Output, error) {
		record("fail:" + str(w, "id"))
		return registry.Output{}, errors.New("boom " + str(w, "text"))
	}})
	// t-flaky fails until it has been called "ok_after" times.
	registry.Register("t-flaky", fake{run: func(_ context.Context, _ registry.Env, w map[string]any) (registry.Output, error) {
		id := str(w, "id")
		rec.mu.Lock()
		rec.tries[id]++
		n := rec.tries[id]
		rec.mu.Unlock()
		if n < 3 {
			return registry.Output{}, errors.New("not yet")
		}
		return registry.Output{Stdout: fmt.Sprint(n)}, nil
	}})
	// t-block waits for the context to end.
	// t-failwhen fails only once the job "slow" is blocked, so the test does not
	// depend on which goroutine the scheduler runs first.
	registry.Register("t-failwhen", fake{run: func(ctx context.Context, _ registry.Env, w map[string]any) (registry.Output, error) {
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
			rec.mu.Lock()
			ready := slices.Contains(rec.events, "block:"+str(w, "after"))
			rec.mu.Unlock()
			if ready {
				return registry.Output{}, errors.New("boom")
			}
		}
		return registry.Output{}, errors.New("the other job never started")
	}})
	registry.Register("t-block", fake{run: func(ctx context.Context, _ registry.Env, w map[string]any) (registry.Output, error) {
		record("block:" + str(w, "id"))
		<-ctx.Done()
		record("unblocked:" + str(w, "id"))
		return registry.Output{}, ctx.Err()
	}})
	// t-conc holds a slot for a moment and tracks how many are running.
	registry.Register("t-conc", fake{run: func(ctx context.Context, _ registry.Env, w map[string]any) (registry.Output, error) {
		n := rec.cur.Add(1)
		for {
			p := rec.peak.Load()
			if n <= p || rec.peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(60 * time.Millisecond)
		rec.cur.Add(-1)
		return registry.Output{}, nil
	}})
	registry.Register("t-sleep", fake{run: func(ctx context.Context, _ registry.Env, w map[string]any) (registry.Output, error) {
		select {
		case <-time.After(5 * time.Second):
			return registry.Output{}, nil
		case <-ctx.Done():
			return registry.Output{}, ctx.Err()
		}
	}})
	registry.Register("t-strict", fake{
		check: func(w map[string]any) error {
			if err := registry.CheckKeys(w, &struct {
				Text string `json:"text"`
			}{}); err != nil {
				return err
			}
			return nil
		},
		run: func(_ context.Context, _ registry.Env, w map[string]any) (registry.Output, error) {
			record("strict")
			return registry.Output{}, nil
		},
	})
	registry.Register("t-plan", planningFake{fake{
		run: func(_ context.Context, _ registry.Env, w map[string]any) (registry.Output, error) {
			record("RAN")
			return registry.Output{}, nil
		},
		plan: func(_ context.Context, _ registry.Env, w map[string]any) (string, error) {
			return "would change " + str(w, "what"), nil
		},
	}})
}

// ---- helpers ----

func bundle(t *testing.T, workflow string, manifestExtra string, files ...string) string {
	t.Helper()
	dir := t.TempDir()
	manifest := "name: test\nversion: 1.0.0\nworkflows:\n  main: main.yaml\n" + manifestExtra
	for name, content := range map[string]string{"manifest.yaml": manifest, "main.yaml": workflow} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i+1 < len(files); i += 2 {
		p := filepath.Join(dir, files[i])
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(files[i+1]), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

type result struct {
	rep *Report
	err error
	log string
}

func runWith(t *testing.T, dir string, o Options) result {
	t.Helper()
	resetRec()
	var logbuf bytes.Buffer
	if o.Mask == nil {
		o.Mask = &secret.Masker{}
	}
	if o.Mode == "" {
		o.Mode = "run"
	}
	if o.Allowed == nil {
		o.Allowed = testAllowed
	}
	if o.WorkDir == "" {
		o.WorkDir = t.TempDir()
	}
	o.Log = joblog.New(&logbuf, "job-12345678", 1, o.Mask)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rep, err := Execute(ctx, dir, o)
	return result{rep, err, logbuf.String()}
}

func (r result) status(job, step string) string {
	if r.rep == nil {
		return "<no report>"
	}
	for _, s := range r.rep.Steps {
		if s.Job == job && s.Step == step {
			return s.Status
		}
	}
	return "<missing>"
}

func events() []string {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return slices.Clone(rec.events)
}

// ---- tests ----

func TestDAGOrderAndLayers(t *testing.T) {
	dir := bundle(t, `
name: dag
jobs:
  - {name: C, needs: [A, B], steps: [{name: s, uses: t-echo, with: {text: C}}]}
  - {name: A, steps: [{name: s, uses: t-echo, with: {text: A}}]}
  - {name: B, needs: [A], steps: [{name: s, uses: t-echo, with: {text: B}}]}
  - {name: D, steps: [{name: s, uses: t-echo, with: {text: D}}]}
`, "")
	r := runWith(t, dir, Options{})
	if r.err != nil {
		t.Fatal(r.err)
	}
	want := [][]string{{"A", "D"}, {"B"}, {"C"}}
	if fmt.Sprint(r.rep.Layers) != fmt.Sprint(want) {
		t.Fatalf("layers = %v, want %v", r.rep.Layers, want)
	}
	ev := events()
	idx := func(s string) int { return slices.Index(ev, s) }
	if !(idx("echo:A") < idx("echo:B") && idx("echo:B") < idx("echo:C")) {
		t.Fatalf("order = %v", ev)
	}
}

func TestCycleAndUnknownNeedsRefusedBeforeAnyStep(t *testing.T) {
	for name, wf := range map[string]string{
		"cycle":         "name: x\njobs:\n  - {name: A, needs: [B], steps: [{name: s, uses: t-echo}]}\n  - {name: B, needs: [A], steps: [{name: s, uses: t-echo}]}\n",
		"self":          "name: x\njobs:\n  - {name: A, needs: [A], steps: [{name: s, uses: t-echo}]}\n",
		"unknown":       "name: x\njobs:\n  - {name: A, needs: [Z], steps: [{name: s, uses: t-echo}]}\n",
		"dup job":       "name: x\njobs:\n  - {name: A, steps: [{name: s, uses: t-echo}]}\n  - {name: A, steps: [{name: s, uses: t-echo}]}\n",
		"dup step":      "name: x\njobs:\n  - {name: A, steps: [{name: s, uses: t-echo}, {name: s, uses: t-echo}]}\n",
		"dup output":    "name: x\njobs:\n  - {name: A, steps: [{name: s, uses: t-echo, output: o}, {name: t, uses: t-echo, output: o}]}\n",
		"unknown field": "name: x\njobs:\n  - {name: A, steps: [{name: s, uses: t-echo, bogus: 1}]}\n",
	} {
		t.Run(name, func(t *testing.T) {
			r := runWith(t, bundle(t, wf, ""), Options{})
			if r.err == nil {
				t.Fatal("accepted")
			}
			if len(events()) != 0 {
				t.Fatalf("a step ran: %v", events())
			}
		})
	}
}

func TestParallelLayerAndCap(t *testing.T) {
	wf := `
name: par
jobs:
  - {name: A, steps: [{name: s, uses: t-conc}]}
  - {name: B, steps: [{name: s, uses: t-conc}]}
  - {name: C, steps: [{name: s, uses: t-conc}]}
`
	runWith(t, bundle(t, wf, ""), Options{})
	if p := rec.peak.Load(); p != 3 {
		t.Fatalf("peak concurrency %d, want 3", p)
	}
	runWith(t, bundle(t, wf, ""), Options{Parallelism: 2})
	if p := rec.peak.Load(); p != 2 {
		t.Fatalf("with parallelism 2, peak concurrency %d", p)
	}
	runWith(t, bundle(t, wf, ""), Options{Parallelism: 1})
	if p := rec.peak.Load(); p != 1 {
		t.Fatalf("with parallelism 1, peak concurrency %d", p)
	}
}

func TestRetries(t *testing.T) {
	wf := `
name: r
jobs:
  - name: A
    steps:
      - {name: s, uses: t-flaky, retries: 2, retry_delay: 10ms, with: {id: a}, output: n}
`
	r := runWith(t, bundle(t, wf, ""), Options{})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := r.rep.Steps[0].Attempts; got != 3 {
		t.Fatalf("attempts = %d", got)
	}
	if !strings.Contains(r.log, `"retry"`) {
		t.Fatalf("no retry event in the log:\n%s", r.log)
	}
	wf2 := strings.Replace(wf, "retries: 2", "retries: 1", 1)
	r = runWith(t, bundle(t, wf2, ""), Options{})
	if r.err == nil || r.rep.Steps[0].Attempts != 2 || r.status("A", "s") != "failed" {
		t.Fatalf("err=%v steps=%+v", r.err, r.rep.Steps)
	}
}

func TestRetryDelayIsHonouredAndCancellable(t *testing.T) {
	wf := `
name: r
jobs:
  - name: A
    steps:
      - {name: s, uses: t-fail, retries: 5, retry_delay: 1h, with: {id: a}}
`
	dir := bundle(t, wf, "")
	resetRec()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(150 * time.Millisecond); cancel() }()
	start := time.Now()
	rep, err := Execute(ctx, dir, Options{Mode: "run", Allowed: testAllowed, WorkDir: t.TempDir(), Mask: &secret.Masker{}})
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err=%v after %v", err, time.Since(start))
	}
	if rep.Steps[0].Status != "cancelled" {
		t.Fatalf("status = %q", rep.Steps[0].Status)
	}
}

func TestStepTimeout(t *testing.T) {
	wf := `
name: t
jobs:
  - name: A
    steps:
      - {name: s, uses: t-sleep, timeout: 100ms}
      - {name: after, uses: t-echo, with: {text: x}}
`
	start := time.Now()
	r := runWith(t, bundle(t, wf, ""), Options{})
	if r.err == nil || time.Since(start) > 4*time.Second {
		t.Fatalf("err=%v after %v", r.err, time.Since(start))
	}
	if !strings.Contains(r.rep.Steps[0].Error, "timed out") || r.status("A", "after") != "skipped" {
		t.Fatalf("%+v", r.rep.Steps)
	}
}

func TestIgnoreErrors(t *testing.T) {
	wf := `
name: i
jobs:
  - name: A
    steps:
      - {name: bad, uses: t-fail, ignore_errors: true, with: {id: 1}}
      - {name: good, uses: t-echo, with: {text: after}}
`
	r := runWith(t, bundle(t, wf, ""), Options{})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if r.status("A", "bad") != "ignored" || r.status("A", "good") != "succeeded" {
		t.Fatalf("%+v", r.rep.Steps)
	}
	if !strings.Contains(r.log, `"ignored"`) {
		t.Fatalf("no ignored event:\n%s", r.log)
	}
}

func TestStepOutputsAndSecondPass(t *testing.T) {
	wf := `
name: o
jobs:
  - name: A
    steps:
      - {name: make, uses: t-echo, output: info, with: {text: '{"host": "h1", "port": 8080}'}}
      - {name: use, uses: t-echo, output: used, with: {text: "{{ steps.info.host }}:{{ steps.info.port }}"}}
      - {name: tpl, uses: t-echo, output: tpl, with: {text: "{{ params.tpl }}"}}
      - {name: raw, uses: t-echo, output: raw, with: {text: "{{ steps.tpl }}"}}
`
	r := runWith(t, bundle(t, wf, "params:\n  greeting: {type: string, default: hi}\n  tpl: {type: string}\n"), Options{Params: map[string]any{"tpl": "{{ params.greeting }}"}})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := r.rep.Outputs["used"]; got != "h1:8080" {
		t.Fatalf("used = %v", got)
	}
	// The output holds template text as data; it is not rendered again.
	if got := r.rep.Outputs["raw"]; got != "{{ params.greeting }}" {
		t.Fatalf("raw = %v", got)
	}
}

func TestFailedJobStopsNextLayerAndCancelsSiblings(t *testing.T) {
	wf := `
name: f
jobs:
  - {name: bad, steps: [{name: s, uses: t-failwhen, with: {after: slow}}]}
  - {name: slow, steps: [{name: s, uses: t-block, with: {id: slow}}, {name: next, uses: t-echo, with: {text: no}}]}
  - {name: later, needs: [bad, slow], steps: [{name: s, uses: t-echo, with: {text: later}}]}
`
	r := runWith(t, bundle(t, wf, ""), Options{})
	if r.err == nil {
		t.Fatal("no error")
	}
	if r.status("bad", "s") != "failed" || r.status("slow", "s") != "cancelled" ||
		r.status("slow", "next") != "skipped" || r.status("later", "s") != "skipped" {
		t.Fatalf("%+v", r.rep.Steps)
	}
	for _, e := range events() {
		if e == "echo:later" || e == "echo:no" {
			t.Fatalf("ran %s", e)
		}
	}
	// The engine waited for the sibling before returning.
	if !slices.Contains(events(), "unblocked:slow") {
		t.Fatalf("events = %v", events())
	}
}

func TestJobDeadlineStopsEverything(t *testing.T) {
	wf := "name: d\njobs:\n  - {name: A, steps: [{name: s, uses: t-block, with: {id: x}}, {name: n, uses: t-echo, with: {text: no}}]}\n"
	resetRec()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	rep, err := Execute(ctx, bundle(t, wf, ""), Options{Mode: "run", Allowed: testAllowed, WorkDir: t.TempDir(), Mask: &secret.Masker{}})
	if err == nil {
		t.Fatal("no error")
	}
	if rep.Steps[0].Status != "cancelled" || rep.Steps[1].Status != "skipped" {
		t.Fatalf("%+v", rep.Steps)
	}
}

func TestUnknownActionAndFieldsFoundBeforeFirstStep(t *testing.T) {
	for name, wf := range map[string]string{
		"unknown action": "name: x\njobs:\n  - name: A\n    steps:\n      - {name: ok, uses: t-echo, with: {text: a}}\n      - {name: bad, uses: nonesuch}\n",
		"unknown field":  "name: x\njobs:\n  - name: A\n    steps:\n      - {name: ok, uses: t-echo, with: {text: a}}\n      - {name: bad, uses: t-strict, with: {text: a, extra: b}}\n",
	} {
		t.Run(name, func(t *testing.T) {
			r := runWith(t, bundle(t, wf, ""), Options{})
			if r.err == nil || len(events()) != 0 {
				t.Fatalf("err=%v events=%v", r.err, events())
			}
		})
	}
}

func TestAllowlistChecksEveryStep(t *testing.T) {
	wf := "name: x\njobs:\n  - name: A\n    steps:\n      - {name: a, uses: t-echo, with: {text: a}}\n      - {name: b, uses: t-fail, with: {id: b}}\n"
	r := runWith(t, bundle(t, wf, ""), Options{Allowed: []string{"t-echo"}})
	if r.err == nil || !strings.Contains(r.err.Error(), "not allowed") || len(events()) != 0 {
		t.Fatalf("err=%v events=%v", r.err, events())
	}
}

func TestParams(t *testing.T) {
	extra := `params:
  name: {type: string, required: true}
  n: {type: int, default: 3}
  on: {type: bool, default: false}
  hosts: {type: list}
`
	wf := `
name: p
jobs:
  - name: A
    steps:
      - {name: s, uses: t-echo, output: o, with: {text: "{{ params.name }}-{{ params.n + 1 }}-{{ params.on }}-{% for h in params.hosts %}{{ h }};{% endfor %}"}}
`
	dir := bundle(t, wf, extra)
	r := runWith(t, dir, Options{Params: map[string]any{"name": "x", "n": int64(4), "on": "true", "hosts": "a, b"}})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := r.rep.Outputs["o"]; got != "x-5-True-a;b;" {
		t.Fatalf("o = %v", got)
	}
	for name, p := range map[string]map[string]any{
		"missing required": {},
		"wrong int":        {"name": "x", "n": "many"},
		"wrong bool":       {"name": "x", "on": "maybe"},
		"undeclared":       {"name": "x", "zzz": "1"},
		"string as int":    {"name": int64(5)},
	} {
		if r := runWith(t, dir, Options{Params: p}); r.err == nil || len(events()) != 0 {
			t.Errorf("%s: err=%v", name, r.err)
		}
	}
}

func TestManifestChecks(t *testing.T) {
	for name, m := range map[string]string{
		"no name":      "version: 1\nworkflows: {main: main.yaml}\n",
		"no version":   "name: x\nworkflows: {main: main.yaml}\n",
		"no workflows": "name: x\nversion: 1\n",
		"missing file": "name: x\nversion: 1\nworkflows: {main: nope.yaml}\n",
		"bad delims":   "name: x\nversion: 1\nworkflows: {main: main.yaml}\ntemplate_delimiters: weird\n",
		"bad type":     "name: x\nversion: 1\nworkflows: {main: main.yaml}\nparams: {a: {type: float}}\n",
		"unknown key":  "name: x\nversion: 1\nworkflows: {main: main.yaml}\nbogus: 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(m), 0o644)
			_ = os.WriteFile(filepath.Join(dir, "main.yaml"), []byte("name: x\njobs:\n  - {name: A, steps: [{name: s, uses: t-echo}]}\n"), 0o644)
			if r := runWith(t, dir, Options{}); r.err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestDefaultWorkflowAndWrapperDir(t *testing.T) {
	dir := bundle(t, "name: x\njobs:\n  - {name: A, steps: [{name: s, uses: t-echo, with: {text: hi}}]}\n", "default_workflow: main\n")
	r := runWith(t, dir, Options{Workflow: ""})
	if r.err != nil || r.rep.Workflow != "main" {
		t.Fatalf("%v %+v", r.err, r.rep)
	}
	outer := t.TempDir()
	if err := os.Rename(dir, filepath.Join(outer, "wrapped")); err != nil {
		t.Fatal(err)
	}
	got, err := findManifestDir(outer)
	if err != nil || filepath.Base(got) != "wrapped" {
		t.Fatalf("%q, %v", got, err)
	}
	if r := runWith(t, dir, Options{Workflow: "nope"}); r.err == nil {
		t.Fatal("unknown workflow accepted")
	}
}

// ---- secrets ----

const hostile = "pa:ss\n  - name: evil\n    uses: t-fail\n#x'\"{{ 7*7 }}"

func TestSecretsNeverReachTextAndCannotInjectYAML(t *testing.T) {
	wf := `
name: s
jobs:
  - name: A
    steps:
      - {name: use, uses: t-echo, output: o, with: {text: "v={{ params.pw }}"}}
      - {name: boom, uses: t-fail, with: {id: 1, text: "{{ params.pw }}"}}
`
	dir := bundle(t, wf, "params:\n  pw: {type: string}\n")
	r := runWith(t, dir, Options{Secrets: map[string]string{"pw": hostile}})
	if r.err == nil {
		t.Fatal("expected the second step to fail")
	}
	// The hostile value did not become a step.
	if len(r.rep.Steps) != 2 {
		t.Fatalf("steps = %+v", r.rep.Steps)
	}
	// The step saw the real value (with the expression written out, not rendered twice).
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if !slices.Contains(rec.events, "echo:v="+hostile) {
		t.Fatalf("the action did not get the value: %q", rec.events)
	}
	blob := r.err.Error() + r.log
	for _, s := range r.rep.Steps {
		blob += s.Error
	}
	for k, v := range r.rep.Outputs {
		blob += k + fmt.Sprint(v)
	}
	for _, part := range []string{hostile, "pa:ss", "{{ 7*7 }}", "name: evil"} {
		if strings.Contains(blob, part) {
			t.Fatalf("%q leaked into:\n%s", part, blob)
		}
	}
	if strings.Contains(blob, "49") && !strings.Contains(blob, "\"duration") {
		t.Log("note: 49 appears, check that it is not 7*7 rendered")
	}
}

func TestUnsafeParamIsNotRenderedTwice(t *testing.T) {
	wf := "name: s\njobs:\n  - {name: A, steps: [{name: s, uses: t-echo, output: o, with: {text: \"{{ params.v }}\"}}]}\n"
	dir := bundle(t, wf, "params:\n  v: {type: string}\n")
	r := runWith(t, dir, Options{Params: map[string]any{"v": "{{ 7*7 }}"}})
	if r.err != nil || r.rep.Outputs["o"] != "{{ 7*7 }}" {
		t.Fatalf("%v %v", r.err, r.rep)
	}
}

func TestSecretMustBeDeclaredString(t *testing.T) {
	wf := "name: s\njobs:\n  - {name: A, steps: [{name: s, uses: t-echo}]}\n"
	if r := runWith(t, bundle(t, wf, ""), Options{Secrets: map[string]string{"pw": "x"}}); r.err == nil {
		t.Fatal("undeclared secret accepted")
	}
	dir := bundle(t, wf, "params:\n  pw: {type: int}\n")
	if r := runWith(t, dir, Options{Secrets: map[string]string{"pw": "1"}}); r.err == nil {
		t.Fatal("non-string secret accepted")
	}
	dir = bundle(t, wf, "params:\n  pw: {type: string}\n")
	if r := runWith(t, dir, Options{Params: map[string]any{"pw": "a"}, Secrets: map[string]string{"pw": "b"}}); r.err == nil {
		t.Fatal("secret and param of one name accepted")
	}
}

func TestStepsInBlockTagRefused(t *testing.T) {
	wf := "name: s\njobs:\n  - {name: A, steps: [{name: s, uses: t-echo, with: {text: \"{% if steps.x %}y{% endif %}\"}}]}\n"
	if r := runWith(t, bundle(t, wf, ""), Options{}); r.err == nil {
		t.Fatal("accepted")
	}
}

func TestKeptTagOutsideWithRefused(t *testing.T) {
	wf := "name: s\njobs:\n  - {name: A, steps: [{name: \"{{ steps.x }}\", uses: t-echo}]}\n"
	if r := runWith(t, bundle(t, wf, ""), Options{}); r.err == nil {
		t.Fatal("accepted")
	}
}

func TestAlternativeDelimitersInWorkflow(t *testing.T) {
	wf := `
name: alt
jobs:
  - name: A
    steps:
      - {name: s, uses: t-echo, output: o, with: {text: "{{ keep }} {< params.x >}"}}
`
	r := runWith(t, bundle(t, wf, "template_delimiters: alternative\nparams:\n  x: {type: string}\n"), Options{Params: map[string]any{"x": "v"}})
	if r.err != nil || r.rep.Outputs["o"] != "{{ keep }} v" {
		t.Fatalf("%v %v", r.err, r.rep)
	}
}

// ---- plan ----

func TestPlanRunsNothingAndShowsRetries(t *testing.T) {
	wf := `
name: pl
jobs:
  - name: A
    steps:
      - {name: make, uses: t-echo, output: o, with: {text: v}}
      - {name: p1, uses: t-plan, retries: 2, with: {what: "{{ params.thing }}"}}
      - {name: p2, uses: t-plan, with: {what: "{{ steps.o }}"}}
  - {name: B, needs: [A], steps: [{name: s, uses: t-echo, with: {text: b}}]}
`
	dir := bundle(t, wf, "params:\n  thing: {type: string, default: pw}\n")
	r := runWith(t, dir, Options{Mode: "plan", Secrets: map[string]string{"thing": "fake-plan-value"}})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if len(events()) != 0 {
		t.Fatalf("a step ran: %v", events())
	}
	if fmt.Sprint(r.rep.Layers) != "[[A] [B]]" || len(r.rep.Steps) != 4 {
		t.Fatalf("%+v", r.rep)
	}
	p1 := r.rep.Steps[1]
	if p1.Retries != 2 || p1.Status != "planned" {
		t.Fatalf("%+v", p1)
	}
	if strings.Contains(p1.Plan, "fake-plan-value") || !strings.Contains(p1.Plan, "would change ***") {
		t.Fatalf("plan = %q", p1.Plan)
	}
	if !strings.Contains(r.rep.Steps[2].Plan, "not shown") {
		t.Fatalf("plan = %q", r.rep.Steps[2].Plan)
	}
}

func TestPlanStillChecksEverything(t *testing.T) {
	wf := "name: pl\njobs:\n  - {name: A, steps: [{name: s, uses: nonesuch}]}\n"
	if r := runWith(t, bundle(t, wf, ""), Options{Mode: "plan"}); r.err == nil {
		t.Fatal("plan accepted an unknown action")
	}
}

// ---- report ----

func TestReportTruncationDropsOldestOutputFirst(t *testing.T) {
	r := &Report{Workflow: "w", Outputs: map[string]any{"a": strings.Repeat("x", 600), "b": strings.Repeat("y", 600), "c": "z"}, order: []string{"a", "b", "c"}}
	data, trunc, err := r.Marshal(800)
	if err != nil || !trunc || len(data) > 800 {
		t.Fatalf("len=%d trunc=%v err=%v", len(data), trunc, err)
	}
	if _, ok := r.Outputs["a"]; ok {
		t.Fatal("oldest output kept")
	}
	if _, ok := r.Outputs["c"]; !ok {
		t.Fatal("newest output dropped")
	}
}

func TestLogCarriesNamesNotValues(t *testing.T) {
	wf := "name: l\njobs:\n  - {name: J1, steps: [{name: S1, uses: t-echo, output: o, with: {text: \"VALUE-IN-WITH\"}}]}\n"
	r := runWith(t, bundle(t, wf, ""), Options{})
	if r.err != nil {
		t.Fatal(r.err)
	}
	for _, want := range []string{`"scope":"run"`, `"scope":"layer"`, `"scope":"job"`, `"scope":"step"`, `"job_id":"job-12345678"`, `"step":"S1"`} {
		if !strings.Contains(r.log, want) {
			t.Errorf("log lacks %s:\n%s", want, r.log)
		}
	}
	if strings.Contains(r.log, "VALUE-IN-WITH") {
		t.Fatalf("a with value is in the log:\n%s", r.log)
	}
}
