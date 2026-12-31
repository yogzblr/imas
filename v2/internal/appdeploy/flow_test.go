package appdeploy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const flowParams = `params:
  p: {type: string}
  pw: {type: string}
  on: {type: bool, default: false}
  l: {type: list, default: [a, b, c]}
  none: {type: list, default: []}
  unset: {type: list}
`

// flow wraps steps in a workflow of one job A.
func flow(steps ...string) string {
	return "name: f\njobs:\n  - name: A\n    steps:\n      - " + strings.Join(steps, "\n      - ") + "\n"
}

// rows shows the report as "job/step[index]=status".
func rows(r result) []string {
	var out []string
	if r.rep != nil {
		for _, s := range r.rep.Steps {
			out = append(out, s.Job+"/"+stepLabel(s.Step, s.Index)+"="+s.Status)
		}
	}
	return out
}

func wantRows(t *testing.T, r result, want ...string) {
	t.Helper()
	if got := rows(r); !slices.Equal(got, want) {
		t.Fatalf("rows = %q, want %q (err %v)", got, want, r.err)
	}
}

func wantEvents(t *testing.T, want ...string) {
	t.Helper()
	if got := events(); !slices.Equal(got, want) {
		t.Fatalf("events = %q, want %q", got, want)
	}
}

func TestWhenOnSteps(t *testing.T) {
	wf := flow(
		`{name: probe, uses: t-echo, output: o, with: {text: '{"go": false}'}}`,
		`{name: lit, uses: t-echo, when: false, with: {text: lit}}`,
		`{name: param, uses: t-echo, when: "{{ params.on }}", with: {text: param}}`,
		`{name: out, uses: t-echo, when: "{{ not steps.o.go }}", with: {text: out}}`,
		`{name: tag, uses: t-echo, when: "{% if params.on %}true{% else %}false{% endif %}", with: {text: tag}}`,
	)
	r := runWith(t, bundle(t, wf, flowParams), Options{})
	if r.err != nil {
		t.Fatal(r.err)
	}
	wantRows(t, r, "A/probe=succeeded", "A/lit=skipped", "A/param=skipped", "A/out=succeeded", "A/tag=skipped")
	if r.rep.Steps[1].Reason != whenFalse || r.rep.Steps[1].Attempts != 0 || !strings.Contains(r.log, `"skipped"`) {
		t.Fatalf("%+v\n%s", r.rep.Steps[1], r.log)
	}
	wantEvents(t, `echo:{"go": false}`, "echo:out")
}

func TestSkippedJobSkipsWhatNeedsIt(t *testing.T) {
	wf := `
name: f
jobs:
  - {name: A, when: "{{ params.on }}", steps: [{name: s, uses: t-echo, output: o, with: {text: a}}]}
  - {name: B, needs: [A], when: "{{ params.nothing }}", steps: [{name: s, uses: t-echo, with: {text: b}}]}
  - {name: C, needs: [B], steps: [{name: s, uses: t-echo, with: {text: c}}]}
  - {name: D, steps: [{name: s, uses: t-echo, when: false, with: {text: d}}]}
  - {name: E, needs: [D], steps: [{name: s, uses: t-echo, with: {text: e}}]}
`
	r := runWith(t, bundle(t, wf, flowParams), Options{})
	if r.err != nil {
		t.Fatal(r.err) // B's when is never read
	}
	// A job whose steps were all skipped is not itself skipped.
	wantEvents(t, "echo:e")
	got := map[string]string{}
	for _, s := range r.rep.Steps {
		got[s.Job] = s.Status + ": " + s.Reason
	}
	want := map[string]string{
		"A": "skipped: " + jobWhenFalse, "B": "skipped: " + needReason("A"), "C": "skipped: " + needReason("B"),
		"D": "skipped: " + whenFalse, "E": "succeeded: ",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v", got)
	}
}

func TestSkippedOutputIsUnset(t *testing.T) {
	skipped := `{name: make, uses: t-echo, output: o, when: false, with: {text: x}}`
	for _, expr := range []string{
		"{{ steps.o }}", "{{ steps.o.f }}", "rm -r {{ steps.o }}/x", "{{ 'd/' ~ steps.o }}",
		"{{ steps.o | string }}", "{{ steps.o | quote }}", "{{ steps.o or 'x' }}",
	} {
		wf := flow(skipped, `{name: use, uses: t-echo, with: {text: "`+expr+`"}}`)
		r := runWith(t, bundle(t, wf, ""), Options{})
		if r.err == nil || len(events()) != 0 {
			t.Errorf("%s: err=%v events=%q", expr, r.err, events())
		}
	}
	wf := flow(skipped,
		`{name: a, uses: t-echo, with: {text: "{{ steps.o | default('d') }}"}}`,
		`{name: b, uses: t-echo, with: {text: "{{ steps.o is defined }}"}}`,
		`{name: c, uses: t-echo, when: "{{ steps.o is defined }}", with: {text: c}}`,
	)
	r := runWith(t, bundle(t, wf, ""), Options{})
	if r.err != nil {
		t.Fatal(r.err)
	}
	wantEvents(t, "echo:d", "echo:False")
	if _, ok := r.rep.Outputs["o"]; ok {
		t.Fatal("a skipped step has an output")
	}
}

func TestForEach(t *testing.T) {
	wf := flow(
		`{name: s, uses: t-echo, for_each: params.l, output: o, when: "{{ item != 'b' }}", with: {text: "{{ item }}"}}`,
		`{name: again, uses: t-echo, for_each: steps.o, with: {text: "again {{ item }}"}}`,
		`{name: found, uses: t-echo, output: found, with: {text: '{"hosts": [{"n": "h1"}, {"n": "h2"}]}'}}`,
		`{name: field, uses: t-echo, for_each: steps.found.hosts, with: {text: "{{ item.n }}"}}`,
		`{name: index, uses: t-echo, for_each: steps.found.hosts.1, when: false, with: {text: x}}`,
	)
	wf = strings.Replace(wf, "for_each: steps.found.hosts.1, when: false", "for_each: params.none", 1)
	r := runWith(t, bundle(t, wf, flowParams), Options{})
	if r.err != nil {
		t.Fatal(r.err)
	}
	wantRows(t, r, "A/s[0]=succeeded", "A/s[1]=skipped", "A/s[2]=succeeded", "A/again[0]=succeeded", "A/again[1]=succeeded",
		"A/found=succeeded", "A/field[0]=succeeded", "A/field[1]=succeeded", "A/index=skipped")
	wantEvents(t, "echo:a", "echo:c", "echo:again a", "echo:again c", `echo:{"hosts": [{"n": "h1"}, {"n": "h2"}]}`, "echo:h1", "echo:h2")
	if got := fmt.Sprint(r.rep.Outputs["o"]); got != "[a c]" {
		t.Fatalf("o = %s", got)
	}
	if last := r.rep.Steps[len(r.rep.Steps)-1]; last.Reason != emptyList {
		t.Fatalf("%+v", last)
	}
	if !strings.Contains(r.log, `"step":"s[2]"`) {
		t.Fatal(r.log)
	}
}

func TestForEachOutputs(t *testing.T) {
	// Nothing to run still gives a list; a source that was skipped gives none.
	wf := flow(
		`{name: empty, uses: t-echo, for_each: params.none, output: e, with: {text: x}}`,
		`{name: all, uses: t-echo, for_each: params.l, output: f, when: false, with: {text: x}}`,
		`{name: n, uses: t-echo, with: {text: "{{ steps.e | length }}{{ steps.f | length }}"}}`,
		`{name: make, uses: t-echo, output: o, when: false, with: {text: '["x"]'}}`,
		`{name: over, uses: t-echo, for_each: steps.o, output: g, with: {text: x}}`,
		`{name: d, uses: t-echo, with: {text: "{{ steps.g is defined }}"}}`,
	)
	r := runWith(t, bundle(t, wf, flowParams), Options{})
	if r.err != nil {
		t.Fatal(r.err)
	}
	wantEvents(t, "echo:00", "echo:False")
	if s := r.status("A", "over"); s != "skipped" {
		t.Fatal(s)
	}
}

func TestForEachFailures(t *testing.T) {
	// A failure stops the items; ignore_errors goes on to the next.
	step := `{name: s, uses: t-fail, for_each: params.l, retries: 1, output: o, with: {id: "{{ item }}"}}`
	r := runWith(t, bundle(t, flow(step), flowParams), Options{})
	wantRows(t, r, "A/s[0]=failed", "A/s[1]=skipped", "A/s[2]=skipped")
	wantEvents(t, "fail:a", "fail:a")
	if !strings.Contains(r.err.Error(), `step "s[0]"`) || r.rep.Steps[1].Reason != "" {
		t.Fatalf("%v %+v", r.err, r.rep.Steps[1])
	}
	r = runWith(t, bundle(t, flow(strings.Replace(step, "retries: 1", "ignore_errors: true", 1)), flowParams), Options{})
	if r.err != nil {
		t.Fatal(r.err)
	}
	wantRows(t, r, "A/s[0]=ignored", "A/s[1]=ignored", "A/s[2]=ignored")
	wantEvents(t, "fail:a", "fail:b", "fail:c")

	// What says what runs fails the job even with ignore_errors.
	big := `["` + strings.Repeat(`x","`, maxItems) + `x"]`
	for name, steps := range map[string][]string{
		"not a list":       {`{name: m, uses: t-echo, output: o, with: {text: "a,b"}}`, `{name: s, uses: t-echo, for_each: steps.o, ignore_errors: true, with: {text: no}}`},
		"missing field":    {`{name: m, uses: t-echo, output: o, with: {text: '{}'}}`, `{name: s, uses: t-echo, for_each: steps.o.x, ignore_errors: true, with: {text: no}}`},
		"unset parameter":  {`{name: s, uses: t-echo, for_each: params.unset, ignore_errors: true, with: {text: no}}`},
		"too many":         {`{name: m, uses: t-echo, output: o, with: {text: '` + big + `'}}`, `{name: s, uses: t-echo, for_each: steps.o, ignore_errors: true, with: {text: no}}`},
		"when not boolean": {`{name: s, uses: t-echo, when: "{{ 'yes' }}", ignore_errors: true, with: {text: no}}`},
		"item when":        {`{name: s, uses: t-echo, for_each: params.l, when: "{{ item }}", ignore_errors: true, with: {text: no}}`},
		"no item outside":  {`{name: s, uses: t-echo, when: "{{ item == 'a' }}", with: {text: no}}`},
	} {
		r := runWith(t, bundle(t, flow(steps...), flowParams), Options{})
		if r.err == nil || slices.Contains(events(), "echo:no") {
			t.Errorf("%s: err=%v", name, r.err)
		}
	}
	// item does not exist outside a repeated step's with and when.
	for name, step := range map[string]string{
		"with": `{name: s, uses: t-echo, with: {text: "{{ item.x }}"}}`,
		"name": `{name: "{{ item }}x", uses: t-echo, for_each: params.l, when: "{{ item.x }}"}`,
	} {
		if r := runWith(t, bundle(t, flow(step), flowParams), Options{}); r.err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWhenAndForEachRefusedBeforeAnyStep(t *testing.T) {
	first := `{name: first, uses: t-echo, output: o, with: {text: a}}`
	for name, step := range map[string]string{
		"when expression":      `{name: s, uses: t-echo, when: "params.on"}`,
		"when empty":           `{name: s, uses: t-echo, when: }`,
		"when list":            `{name: s, uses: t-echo, when: [true]}`,
		"when bad template":    `{name: s, uses: t-echo, when: "{{ ( }}"}`,
		"when steps block":     `{name: s, uses: t-echo, when: "{% if steps.o %}true{% endif %}"}`,
		"for_each template":    `{name: s, uses: t-echo, for_each: "{{ params.l }}"}`,
		"for_each literal":     `{name: s, uses: t-echo, for_each: [a, b]}`,
		"for_each empty":       `{name: s, uses: t-echo, for_each: }`,
		"for_each expression":  `{name: s, uses: t-echo, for_each: "params.l | list"}`,
		"for_each env":         `{name: s, uses: t-echo, for_each: env.PATH}`,
		"for_each not a list":  `{name: s, uses: t-echo, for_each: params.p}`,
		"for_each undeclared":  `{name: s, uses: t-echo, for_each: params.nope}`,
		"for_each no producer": `{name: s, uses: t-echo, for_each: steps.nope}`,
		"for_each itself":      `{name: s, uses: t-echo, output: me, for_each: steps.me}`,
		"unknown action":       `{name: s, uses: nonesuch, for_each: params.l, when: false}`,
		"templated uses":       `{name: s, uses: "{{ item }}", for_each: params.l}`,
	} {
		r := runWith(t, bundle(t, flow(first, step), flowParams), Options{})
		if r.err == nil || len(events()) != 0 {
			t.Errorf("%s: err=%v events=%q", name, r.err, events())
		}
	}
	// A skipped or repeated step is held to the allowlist like any other.
	for _, step := range []string{
		`{name: s, uses: t-fail, for_each: params.l}`, `{name: s, uses: t-fail, for_each: params.none}`, `{name: s, uses: t-fail, when: false}`,
	} {
		r := runWith(t, bundle(t, flow(first, step), flowParams), Options{Allowed: []string{"t-echo"}})
		if r.err == nil || !strings.Contains(r.err.Error(), "not allowed") || len(events()) != 0 {
			t.Errorf("%s: err=%v events=%q", step, r.err, events())
		}
	}
	// A parallel job's output cannot be iterated: it may not exist yet.
	wf := "name: s\njobs:\n  - {name: A, steps: [" + first + "]}\n  - {name: B, steps: [{name: s, uses: t-echo, for_each: steps.o}]}\n"
	if r := runWith(t, bundle(t, wf, ""), Options{}); r.err == nil || len(events()) != 0 {
		t.Errorf("parallel: err=%v", r.err)
	}
}

// The H1 values, as items of a list parameter and of a step output: each stays
// one value, and only the number of items sets the number of runs.
func TestForEachItemNeverChangesTheWorkflow(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte(injection))
	values := []any{injection, hostile, "a: b", "a,b", "{{ params.pw }}", "{% for x in [1] %}{% endfor %}", encoded}
	asJSON, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	for name, source := range map[string]string{"parameter": "params.l", "output": "steps.list"} {
		for _, expr := range []string{"{{ item }}", "{% for v in [item] %}{{ v }}{% endfor %}"} {
			steps := []string{
				`{name: list, uses: t-echo, output: list, with: {text: "{{ params.p }}"}}`,
				`{name: s, uses: t-echo, output: o, for_each: ` + source + `, with: {text: "` + expr + `"}}`,
			}
			r := runWith(t, bundle(t, flow(steps...), flowParams), Options{Params: map[string]any{"l": values, "p": string(asJSON)}})
			if r.err != nil {
				t.Fatal(name, r.err)
			}
			if len(r.rep.Steps) != 1+len(values) {
				t.Fatalf("%s: the values changed the workflow: %q", name, rows(r))
			}
			got, _ := r.rep.Outputs["o"].([]string)
			want := make([]string, len(values))
			for i, v := range values {
				want[i] = v.(string)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("%s %s: got %q", name, expr, got)
			}
		}
	}
	// The same through a map key and a file the template action renders.
	dir := bundle(t, flow(
		`{name: k, uses: t-echo, for_each: params.l, with: {text: {"{{ item }}": v}}}`,
		`{name: f, uses: template, for_each: params.l, with: {src: t.j2, dest: "{{ params.p }}/{{ item | sha256 }}"}}`,
	), flowParams, "t.j2", "{{ item }}")
	out := t.TempDir()
	r := runWith(t, dir, Options{Allowed: []string{"t-echo", "template"}, Params: map[string]any{"l": []any{injection}, "p": filepath.ToSlash(out)}})
	if r.err != nil {
		t.Fatal(r.err)
	}
	wantRows(t, r, "A/k[0]=succeeded", "A/f[0]=succeeded")
	files, _ := filepath.Glob(filepath.Join(out, "*"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	if b, _ := os.ReadFile(files[0]); string(b) != injection {
		t.Fatalf("file = %q", b)
	}
}

// A when renders to true or false; a value cannot make it anything else.
func TestParameterValueInWhen(t *testing.T) {
	for _, value := range []string{injection, hostile, "{{ true }}", "true\n  - name: x", "1", ""} {
		for _, secret := range []bool{false, true} {
			o := Options{Params: map[string]any{"p": value}}
			if secret {
				o = Options{Secrets: map[string]string{"p": value}}
			}
			wf := flow(`{name: s, uses: t-echo, when: "{{ params.p }}", ignore_errors: true, with: {text: no}}`)
			r := runWith(t, bundle(t, wf, flowParams), o)
			if r.err == nil || len(events()) != 0 || len(r.rep.Steps) != 1 {
				t.Fatalf("%q: err=%v events=%q", value, r.err, events())
			}
			if value != "" && value != "1" && strings.Contains(r.err.Error()+r.log, value) {
				t.Fatalf("the value is quoted: %v", r.err)
			}
			wf = strings.Replace(wf, `{{ params.p }}`, `{{ params.p == 'x' }}`, 1)
			r = runWith(t, bundle(t, wf, flowParams), o)
			if r.err != nil {
				t.Fatal(r.err)
			}
			wantRows(t, r, "A/s=skipped")
		}
	}
}

func TestPlanShowsWhenAndForEach(t *testing.T) {
	wf := `
name: pl
jobs:
  - name: off
    when: "{{ params.on }}"
    steps:
      - {name: s, uses: t-plan, output: gone, with: {what: x}}
  - {name: after, needs: [off], steps: [{name: s, uses: t-plan, with: {what: x}}]}
  - name: A
    steps:
      - {name: each, uses: t-plan, for_each: params.l, when: "{{ item != 'b' }}", with: {what: "{{ item }}"}}
      - {name: none, uses: t-plan, for_each: params.none, with: {what: x}}
      - {name: make, uses: t-echo, output: o, with: {text: v}}
      - {name: cond, uses: t-plan, output: c, when: "{{ steps.o is defined }}", with: {what: x}}
      - {name: later, uses: t-plan, for_each: steps.c, output: d, with: {what: "{{ item }}"}}
      - {name: guard, uses: t-plan, with: {what: "{{ steps.o is defined }}"}}
  - {name: B, needs: [off], steps: [{name: s, uses: t-echo, with: {text: b}}]}
  - {name: C, when: "{{ steps.o == 'v' }}", needs: [A], steps: [{name: s, uses: t-echo, output: maybe, with: {text: c}}]}
  - {name: D, needs: [C], steps: [{name: s, uses: t-echo, for_each: steps.maybe, with: {text: d}}]}
  - {name: E, needs: [A], steps: [{name: s, uses: t-echo, for_each: steps.gone, with: {text: e}}]}
`
	r := runWith(t, bundle(t, wf, flowParams), Options{Mode: "plan", Secrets: map[string]string{"pw": "b"}})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if len(events()) != 0 {
		t.Fatalf("a step ran: %v", events())
	}
	got := map[string]string{}
	for _, s := range r.rep.Steps {
		got[s.Job+"/"+stepLabel(s.Step, s.Index)] = strings.Join([]string{s.Status, s.Reason, s.Item, s.Plan}, "|")
	}
	const notShownItems = "not shown: the items exist only when the workflow runs"
	const notShown = "not shown: the step's with needs a value that exists only when the workflow runs"
	for row, want := range map[string]string{
		"off/s":     `skipped|the job's when is false; output "gone" is not set||`,
		"after/s":   `skipped|needs job "off", which was skipped||`,
		"B/s":       `skipped|needs job "off", which was skipped||`,
		"A/each[0]": "planned||a|would change a",
		"A/each[1]": "skipped|when is false|***|", // the secret is "b"
		"A/each[2]": "planned||c|would change c",
		"A/none":    "skipped|the for_each list is empty||",
		"A/cond":    `planned|when is decided in the run; if it is false, output "c" is not set||would change x`,
		"A/later":   "planned|repeated once per item of steps.c, which is known in the run; skipped if the step that sets steps.c is||" + notShownItems,
		"A/guard":   "planned|||" + notShown,
		"C/s":       `planned|the job's when is decided in the run; if the job is skipped, output "maybe" is not set||`,
		"D/s":       `planned|needs job "C", and is skipped if that job is; repeated once per item of steps.maybe, which is known in the run; skipped if the step that sets steps.maybe is||`,
		"E/s":       "skipped|for_each: steps.gone is not set, because its step was skipped||",
	} {
		// "***" stands for the masked secret wherever it appears.
		if strings.ReplaceAll(got[row], "***", "b") != strings.ReplaceAll(want, "***", "b") {
			t.Errorf("%s:\n got %q\nwant %q", row, got[row], want)
		}
	}
}
