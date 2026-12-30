package appdeploy

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
)

const injection = "v\n  - name: injected\n    uses: t-fail\n    with: {id: injected}\n# {{ 7*7 }} {% if true %}"

func oneStep(t *testing.T, r result, want string) {
	t.Helper()
	if r.err != nil {
		t.Fatal(r.err)
	}
	if len(r.rep.Steps) != 1 {
		t.Fatalf("the value changed the workflow: %+v", r.rep.Steps)
	}
	if got := r.rep.Outputs["o"]; got != want {
		t.Fatalf("the step got %q, want %q", got, want)
	}
}

// However a template reaches a parameter, the value stays inside the field it
// was rendered into.
func TestParameterValueNeverChangesTheWorkflow(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte(injection))
	for name, c := range map[string]struct{ expr, value, want string }{
		"attribute":     {`{{ params.p }}`, injection, injection},
		"index":         {`{{ params['p'] }}`, injection, injection},
		"get":           {`{{ params.get('p') }}`, injection, injection},
		"built key":     {`{{ params['p' ~ ''] }}`, injection, injection},
		"items":         {`{% for k, v in params.items() %}{{ v }}{% endfor %}`, injection, injection},
		"values":        {`{% for v in params.values() %}{{ v }}{% endfor %}`, injection, injection},
		"b64decode":     {`{{ params.p | b64decode }}`, encoded, injection},
		"plain looking": {`{{ params.p | b64decode }}`, base64.StdEncoding.EncodeToString([]byte("a: b")), "a: b"},
	} {
		for _, secret := range []bool{false, true} {
			t.Run(name+map[bool]string{true: " secret"}[secret], func(t *testing.T) {
				// Single quoted in YAML, so a quote of the template is doubled.
				wf := "name: s\njobs:\n  - name: A\n    steps:\n      - name: s\n        uses: t-echo\n        output: o\n        with:\n          text: '" +
					strings.ReplaceAll(c.expr, "'", "''") + "'\n"
				o := Options{Params: map[string]any{"p": c.value}}
				if secret {
					o = Options{Secrets: map[string]string{"p": c.value}}
				}
				r := runWith(t, bundle(t, wf, "params:\n  p: {type: string}\n"), o)
				want := c.want
				if secret {
					if r.err != nil || len(r.rep.Steps) != 1 {
						t.Fatalf("%v %+v", r.err, r.rep)
					}
					rec.mu.Lock()
					defer rec.mu.Unlock()
					if !slices.Contains(rec.events, "echo:"+want) {
						t.Fatalf("events = %q", rec.events)
					}
					return
				}
				oneStep(t, r, want)
			})
		}
	}
}

// Block scalars and comments were rendered as text before the YAML was read.
func TestParameterValueInBlockScalarAndComment(t *testing.T) {
	wf := `
name: s
jobs:
  - name: A
    steps:
      - name: s
        uses: t-echo
        output: o
        # {{ params.get("p") }}
        with:
          text: |-
            {{ params.get("p") }}
`
	oneStep(t, runWith(t, bundle(t, wf, "params:\n  p: {type: string}\n"), Options{Params: map[string]any{"p": injection}}), injection)
}

func TestTemplatesOutsideWith(t *testing.T) {
	const extra = "params:\n  p: {type: string}\n  n: {type: string}\n  pw: {type: string}\n"
	wf := `
name: "{{ params.p }}"
jobs:
  - name: "job {{ params.p }}"
    steps:
      - {name: "step {{ params.p }}", uses: t-echo, retries: "{{ params.n }}", ignore_errors: "{{ 'true' }}", timeout: "{{ params.n }}m", with: {text: hi}}
`
	r := runWith(t, bundle(t, wf, extra), Options{Params: map[string]any{"p": injection, "n": "2"}})
	if r.err != nil {
		t.Fatal(r.err)
	}
	s := r.rep.Steps
	if len(s) != 1 || s[0].Job != "job "+injection || s[0].Step != "step "+injection || s[0].Retries != 2 {
		t.Fatalf("%+v", s)
	}

	for name, step := range map[string]string{
		"uses":                     `{name: s, uses: "{{ params.p }}"}`,
		"output":                   `{name: s, uses: t-echo, output: "{{ params.p }}"}`,
		"secret in a name":         `{name: "{{ params.pw }}", uses: t-echo}`,
		"field name":               `{name: s, uses: t-echo, with: {"{{ params.p }}": x}}`,
		"retries not a number":     `{name: s, uses: t-echo, retries: "{{ params.p }}"}`,
		"unbalanced template":      `{name: s, uses: t-echo, with: {text: "{% if params.p %}x"}}`,
		"unquoted template":        `{name: s, uses: t-echo, with: {text: {{ params.p }}}}`,
		"unquoted typed template":  `{name: s, uses: t-echo, retries: {{ params.n }}}`,
		"steps outside with":       `{name: s, uses: t-echo, timeout: "{{ steps.x }}"}`,
		"rendered text as retries": `{name: s, uses: t-echo, retries: "2"}`,
	} {
		t.Run(name, func(t *testing.T) {
			wf := "name: s\njobs:\n  - {name: A, steps: [{name: first, uses: t-echo, with: {text: a}}, " + step + "]}\n"
			r := runWith(t, bundle(t, wf, extra), Options{
				Params: map[string]any{"p": "t-echo", "n": "1"}, Secrets: map[string]string{"pw": "s3cr3t"},
			})
			if r.err == nil || len(events()) != 0 {
				t.Fatalf("err=%v events=%v", r.err, events())
			}
			if strings.Contains(r.err.Error()+r.log, "s3cr3t") {
				t.Fatalf("secret in %v", r.err)
			}
		})
	}
	needs := "name: s\njobs:\n  - {name: t-echo, steps: [{name: s, uses: t-echo, with: {text: a}}]}\n" +
		"  - {name: B, needs: [\"{{ params.p }}\"], steps: [{name: s, uses: t-echo, with: {text: b}}]}\n"
	if r := runWith(t, bundle(t, needs, extra), Options{Params: map[string]any{"p": "t-echo"}}); r.err == nil || len(events()) != 0 {
		t.Fatalf("needs: err=%v", r.err)
	}
}

// Structure cannot be generated: a block tag around lines of the file is not
// YAML.
func TestStructuralBlockTagsRefused(t *testing.T) {
	for name, wf := range map[string]string{
		"for": "name: s\njobs:\n  - name: A\n    steps:\n{% for h in params.hosts %}\n      - {name: \"{{ h }}\", uses: t-echo, with: {text: a}}\n{% endfor %}\n",
		"if":  "name: s\njobs:\n  - name: A\n    steps:\n      - {name: a, uses: t-echo, with: {text: a}}\n{% if params.hosts %}\n      - {name: b, uses: t-echo, with: {text: b}}\n{% endif %}\n",
	} {
		t.Run(name, func(t *testing.T) {
			r := runWith(t, bundle(t, wf, "params:\n  hosts: {type: list, default: [x]}\n"), Options{})
			if r.err == nil || !strings.Contains(r.err.Error(), "read as YAML") || len(events()) != 0 {
				t.Fatalf("err=%v events=%v", r.err, events())
			}
		})
	}
}

// A map key below a field may be a template, but two keys cannot become one.
func TestTemplatedKeys(t *testing.T) {
	wf := "name: s\njobs:\n  - {name: A, steps: [{name: s, uses: t-echo, output: o, with: {text: {\"{{ params.k }}\": v, fixed: w}}}]}\n"
	dir := bundle(t, wf, "params:\n  k: {type: string}\n")
	if r := runWith(t, dir, Options{Params: map[string]any{"k": "other"}}); r.err != nil {
		t.Fatal(r.err)
	}
	if r := runWith(t, dir, Options{Params: map[string]any{"k": "fixed"}}); r.err == nil || !strings.Contains(r.err.Error(), "same text") {
		t.Fatalf("err = %v", r.err)
	}
}
