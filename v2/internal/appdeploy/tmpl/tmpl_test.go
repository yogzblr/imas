package tmpl

import (
	"testing"
)

func newR(t *testing.T, alt bool) *Renderer {
	t.Helper()
	r, err := NewRenderer(alt, func(n string) ([]byte, error) { return []byte("file:" + n), nil })
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRenderBasics(t *testing.T) {
	r := newR(t, false)
	ctx := map[string]any{"params": map[string]any{"n": "x y", "list": []any{"a", "b"}, "port": 80}}
	for src, want := range map[string]string{
		"{{ params.n }}":                                         "x y",
		"{{ params.n | b64encode }}":                             "eCB5",
		"{{ 'eCB5' | b64decode }}":                               "x y",
		"{{ 'abc' | sha256 }}":                                   "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		"{{ params.n | quote }}":                                 `"x y"`,
		"{{ \"it's\" | squote }}":                                `'it'\''s'`,
		"{{ params.list | to_json }}":                            `["a","b"]`,
		"{{ params.list | to_yaml }}":                            "- a\n- b\n",
		"{{ ('a:\n  b: 1' | from_yaml).a.b }}":                   "1",
		"{{ ('{\"a\": 3}' | from_json).a }}":                     "3",
		"{{ 'a,b,c' | split(',') | length }}":                    "3",
		"{{ 'a\nb' | nindent(2) }}":                              "\n  a\n  b",
		"{{ 'v1.2' | regex_replace('[.]', '-') }}":               "v1-2",
		"{{ 'v1.2' | regex_match('^v[0-9]') }}":                  "True",
		"{{ ' x ' | trim }}":                                     "x",
		"{{ 'f.txt' | file_content }}":                           "file:f.txt",
		"{% for i in params.list %}{{ i }}{% endfor %}":          "ab",
		"{% if params.port > 10 %}big{% else %}small{% endif %}": "big",
	} {
		got, err := r.Render(src, ctx)
		if err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", src, got, err, want)
		}
	}
}

func TestRenderUndefinedIsError(t *testing.T) {
	if _, err := newR(t, false).Render("{{ params.nope }}", map[string]any{"params": map[string]any{}}); err == nil {
		t.Fatal("undefined value rendered")
	}
}

func TestRenderNoFileAccess(t *testing.T) {
	for _, src := range []string{`{% include "/etc/passwd" %}`, `{% extends "/etc/passwd" %}`, `{% import "/etc/passwd" as x %}`} {
		if _, err := newR(t, false).Render(src, nil); err == nil {
			t.Errorf("%s was accepted", src)
		}
	}
}

func TestAlternativeDelimiters(t *testing.T) {
	r := newR(t, true)
	got, err := r.Render("{{ literal }} {< params.a >} {<% if true %>}y{<% endif %>}{<# gone #>}", map[string]any{"params": map[string]any{"a": "v"}})
	if err != nil || got != "{{ literal }} v y" {
		t.Fatalf("%q, %v", got, err)
	}
}

// A step output is data: a value that looks like a template is not rendered.
func TestOutputIsNotATemplate(t *testing.T) {
	r := newR(t, false)
	got, err := r.Render("{{ steps.o }}", map[string]any{"steps": map[string]any{"o": "{{ params.secret }}"}})
	if err != nil || got != "{{ params.secret }}" {
		t.Fatalf("%q, %v", got, err)
	}
}

// gonja parses a conditional expression nested inside another only when the
// inner one is in parentheses. The unparenthesised chain is a parse error,
// never a wrong answer. Documented in docs/C.md.
func TestNestedConditionals(t *testing.T) {
	r := newR(t, false)
	ctx := map[string]any{"params": map[string]any{"a": false, "b": true}}
	for src, want := range map[string]string{
		"{{ 'x' if params.a else ('y' if params.b else 'z') }}":                "y",
		"{{ ('p' if params.b else 'q') if params.b else 'r' }}":                "p",
		"{% if params.b %}{% if params.a %}1{% else %}2{% endif %}{% endif %}": "2",
		"{{ 'x' if params.b and not (params.a and params.b) else 'y' }}":       "x",
	} {
		if got, err := r.Render(src, ctx); err != nil || got != want {
			t.Errorf("%s = %q, %v; want %q", src, got, err, want)
		}
	}
	if got, err := r.Render("{{ 'x' if params.a else 'y' if params.b else 'z' }}", ctx); err == nil {
		t.Errorf("the unparenthesised chain rendered %q; it was a parse error when this was written", got)
	}
}
