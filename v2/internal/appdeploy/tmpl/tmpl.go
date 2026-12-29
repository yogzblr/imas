// Package tmpl is the Jinja2 renderer for workflows and template files.
package tmpl

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/nikolalohinski/gonja/v2/builtins"
	controlstructures "github.com/nikolalohinski/gonja/v2/builtins/control_structures"
	"github.com/nikolalohinski/gonja/v2/config"
	"github.com/nikolalohinski/gonja/v2/exec"
	"github.com/nikolalohinski/gonja/v2/loaders"
	"github.com/nikolalohinski/gonja/v2/parser"
	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v3"
)

// Delimiters are the three tag pairs of a template.
type Delimiters struct{ Var, Block, Comment [2]string }

var (
	defaultDelims     = Delimiters{Var: [2]string{"{{", "}}"}, Block: [2]string{"{%", "%}"}, Comment: [2]string{"{#", "#}"}}
	alternativeDelims = Delimiters{Var: [2]string{"{<", ">}"}, Block: [2]string{"{<%", "%>}"}, Comment: [2]string{"{<#", "#>}"}}
)

// Package tmpl is the Jinja2 renderer for workflows and template files.
// Renderer renders Jinja2 templates with the manifest's delimiters and the
// agent's filters. Undefined values are errors. It has no include, extends,
// import or from, so a template can read no file except through file_content,
// which the caller controls.
type Renderer struct {
	cfg    *config.Config
	delims Delimiters
	env    *exec.Environment
}

// StepsRef finds a reference to the steps variable inside a tag's text.
var StepsRef = regexp.MustCompile(`(^|[^A-Za-z0-9_.])steps\b`)

// NewRenderer builds a renderer. readFile serves the file_content filter.
func NewRenderer(alternative bool, readFile func(string) ([]byte, error)) (*Renderer, error) {
	d := defaultDelims
	if alternative {
		d = alternativeDelims
	}
	cfg := config.New()
	cfg.VariableStartString, cfg.VariableEndString = d.Var[0], d.Var[1]
	cfg.BlockStartString, cfg.BlockEndString = d.Block[0], d.Block[1]
	cfg.CommentStartString, cfg.CommentEndString = d.Comment[0], d.Comment[1]
	cfg.StrictUndefined = true

	// A new set, so the shared one is never changed.
	filters := exec.NewFilterSet(map[string]exec.FilterFunction{})
	filters.Update(builtins.Filters)
	for name, f := range agentFilters(readFile) {
		register := filters.Register
		if filters.Exists(name) {
			register = filters.Replace
		}
		if err := register(name, f); err != nil {
			return nil, err
		}
	}
	structures := exec.NewControlStructureSet(map[string]parser.ControlStructureParser{})
	for _, name := range []string{"autoescape", "block", "filter", "for", "if", "macro", "raw", "set", "with", "do", "break", "continue", "call"} {
		p, ok := controlstructures.All.Get(name)
		if !ok {
			return nil, fmt.Errorf("template engine has no %q", name)
		}
		if err := structures.Register(name, p); err != nil {
			return nil, err
		}
	}
	return &Renderer{cfg: cfg, delims: d, env: &exec.Environment{
		Filters:           filters,
		Tests:             builtins.Tests,
		ControlStructures: structures,
		Context:           exec.EmptyContext().Update(builtins.GlobalFunctions).Update(builtins.GlobalVariables),
		Methods:           builtins.Methods,
	}}, nil
}

// Render renders src. ctx holds params, steps, manifest_dir and env.
func (r *Renderer) Render(src string, ctx map[string]any) (out string, err error) {
	// The engine panics on some inputs; that is a failed step, not a crash.
	defer func() {
		if p := recover(); p != nil {
			out, err = "", errors.New("template: the template engine failed on this input")
		}
	}()
	if !r.hasTags(src) {
		return src, nil
	}
	loader, err := loaders.NewMemoryLoader(map[string]string{"/template": src})
	if err != nil {
		return "", err
	}
	t, err := exec.NewTemplate("/template", r.cfg, loader, r.env)
	if err != nil {
		return "", fmt.Errorf("template: %s", firstLine(err))
	}
	s, err := t.ExecuteToString(exec.NewContext(ctx))
	if err != nil {
		return "", fmt.Errorf("template: %s", firstLine(err))
	}
	return s, nil
}

func (r *Renderer) hasTags(src string) bool {
	return strings.Contains(src, r.delims.Var[0]) || strings.Contains(src, r.delims.Block[0]) || strings.Contains(src, r.delims.Comment[0])
}

// firstLine keeps an error to one line. Template errors quote the template,
// never a value, but one line is enough to find the place.
func firstLine(err error) string {
	s := err.Error()
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// RenderLater renders src as the first of two passes. A variable tag for which
// keep returns true (its text is given, without delimiters) is left as it is
// for the second pass. A block tag that keep selects is an error.
func (r *Renderer) RenderLater(src string, ctx map[string]any, keep func(inner string) bool) (string, error) {
	var kept []string
	var out bytes.Buffer
	rest := src
	for {
		i, kind := r.nextTag(rest)
		if i < 0 {
			out.WriteString(rest)
			break
		}
		out.WriteString(rest[:i])
		rest = rest[i:]
		var pair [2]string
		switch kind {
		case 'v':
			pair = r.delims.Var
		case 'b':
			pair = r.delims.Block
		default:
			pair = r.delims.Comment
		}
		end := indexTagEnd(rest, len(pair[0]), pair[1])
		if end < 0 {
			// Let the engine report it.
			out.WriteString(rest)
			rest = ""
			break
		}
		tag := rest[:end+len(pair[1])]
		inner := tag[len(pair[0]) : len(tag)-len(pair[1])]
		switch {
		case kind != 'c' && keep(inner):
			if kind == 'b' {
				return "", errors.New("template: a block tag may not use steps, secrets or values that are not plain text; use them in a variable tag inside a step's with")
			}
			out.WriteString(fmt.Sprintf("\x00imas-keep-%d\x00", len(kept)))
			kept = append(kept, tag)
		default:
			out.WriteString(tag)
		}
		rest = rest[len(tag):]
	}
	s, err := r.Render(out.String(), ctx)
	if err != nil {
		return "", err
	}
	for i, tag := range kept {
		s = strings.ReplaceAll(s, fmt.Sprintf("\x00imas-keep-%d\x00", i), tag)
	}
	return s, nil
}

// nextTag finds the earliest opening delimiter. The block and comment openers
// of the alternative form start with the variable opener, so the longest one
// that matches wins.
func (r *Renderer) nextTag(s string) (int, byte) {
	best, kind := -1, byte(0)
	for _, c := range []struct {
		open string
		kind byte
	}{{r.delims.Block[0], 'b'}, {r.delims.Comment[0], 'c'}, {r.delims.Var[0], 'v'}} {
		if i := strings.Index(s, c.open); i >= 0 && (best < 0 || i < best) {
			best, kind = i, c.kind
		}
	}
	if best >= 0 && kind == 'v' {
		// {<% is a block opener even though it starts like {<.
		rest := s[best:]
		if strings.HasPrefix(rest, r.delims.Block[0]) {
			kind = 'b'
		} else if strings.HasPrefix(rest, r.delims.Comment[0]) {
			kind = 'c'
		}
	}
	return best, kind
}

// indexTagEnd finds the closing delimiter, skipping quoted strings.
func indexTagEnd(s string, from int, closer string) int {
	var quote byte
	for i := from; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case strings.HasPrefix(s[i:], closer):
			return i
		}
	}
	return -1
}

// HasDelimiters reports whether s holds an opening delimiter.
func (r *Renderer) HasDelimiters(s string) bool { return r.hasTags(s) }

func agentFilters(readFile func(string) ([]byte, error)) map[string]exec.FilterFunction {
	str := func(f func(string) (string, error)) exec.FilterFunction {
		return func(e *exec.Evaluator, in *exec.Value, p *exec.VarArgs) *exec.Value {
			if in.IsError() {
				return in
			}
			if err := p.Take(); err != nil {
				return exec.AsValue(exec.ErrInvalidCall(err))
			}
			s, err := f(in.String())
			if err != nil {
				return exec.AsValue(err)
			}
			return exec.AsValue(s)
		}
	}
	hexSum := func(sum func([]byte) []byte) func(string) (string, error) {
		return func(s string) (string, error) { return hex.EncodeToString(sum([]byte(s))), nil }
	}
	dump := func(name string, f func(any) ([]byte, error)) exec.FilterFunction {
		return func(e *exec.Evaluator, in *exec.Value, p *exec.VarArgs) *exec.Value {
			if in.IsError() {
				return in
			}
			if err := p.Take(); err != nil {
				return exec.AsValue(exec.ErrInvalidCall(err))
			}
			b, err := f(plain(in.Interface()))
			if err != nil {
				return exec.AsValue(fmt.Errorf("%s: %w", name, err))
			}
			return exec.AsValue(string(b))
		}
	}
	load := func(name string, f func([]byte, any) error) exec.FilterFunction {
		return str2value(name, func(s string) (any, error) {
			var v any
			if err := f([]byte(s), &v); err != nil {
				return nil, errors.New("the text is not valid")
			}
			return v, nil
		})
	}
	return map[string]exec.FilterFunction{
		"b64encode": str(func(s string) (string, error) { return base64.StdEncoding.EncodeToString([]byte(s)), nil }),
		"b64decode": str(func(s string) (string, error) {
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				return "", errors.New("b64decode: not valid base64")
			}
			return string(b), nil
		}),
		"sha256": str(hexSum(func(b []byte) []byte { s := sha256.Sum256(b); return s[:] })),
		"sha512": str(hexSum(func(b []byte) []byte { s := sha512.Sum512(b); return s[:] })),
		"quote": str(func(s string) (string, error) {
			return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`, nil
		}),
		"squote":         str(func(s string) (string, error) { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'", nil }),
		"trim":           str(func(s string) (string, error) { return strings.TrimSpace(s), nil }),
		"to_json":        dump("to_json", func(v any) ([]byte, error) { return json.Marshal(v) }),
		"to_json_pretty": dump("to_json_pretty", func(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }),
		"to_yaml":        dump("to_yaml", func(v any) ([]byte, error) { return yaml.Marshal(v) }),
		"to_toml":        dump("to_toml", func(v any) ([]byte, error) { return toml.Marshal(v) }),
		"from_json":      load("from_json", UnmarshalJSON),
		"from_yaml":      load("from_yaml", yaml.Unmarshal),
		"from_toml":      load("from_toml", toml.Unmarshal),
		"indent":         indentFilter(false),
		"nindent":        indentFilter(true),
		"split": func(e *exec.Evaluator, in *exec.Value, p *exec.VarArgs) *exec.Value {
			if in.IsError() {
				return in
			}
			var sep string
			if err := p.Take(exec.PositionalArgument("sep", nil, takeString(&sep))); err != nil {
				return exec.AsValue(exec.ErrInvalidCall(err))
			}
			parts := strings.Split(in.String(), sep)
			out := make([]any, len(parts))
			for i, s := range parts {
				out[i] = s
			}
			return exec.AsValue(out)
		},
		"regex_replace": func(e *exec.Evaluator, in *exec.Value, p *exec.VarArgs) *exec.Value {
			if in.IsError() {
				return in
			}
			var pattern, repl string
			if err := p.Take(
				exec.PositionalArgument("pattern", nil, takeString(&pattern)),
				exec.PositionalArgument("replacement", nil, takeString(&repl)),
			); err != nil {
				return exec.AsValue(exec.ErrInvalidCall(err))
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				return exec.AsValue(errors.New("regex_replace: bad pattern"))
			}
			return exec.AsValue(re.ReplaceAllString(in.String(), repl))
		},
		"regex_match": func(e *exec.Evaluator, in *exec.Value, p *exec.VarArgs) *exec.Value {
			if in.IsError() {
				return in
			}
			var pattern string
			if err := p.Take(exec.PositionalArgument("pattern", nil, takeString(&pattern))); err != nil {
				return exec.AsValue(exec.ErrInvalidCall(err))
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				return exec.AsValue(errors.New("regex_match: bad pattern"))
			}
			return exec.AsValue(re.MatchString(in.String()))
		},
		"file_content": str(func(name string) (string, error) {
			if readFile == nil {
				return "", errors.New("file_content: no files are available here")
			}
			b, err := readFile(name)
			if err != nil {
				return "", errors.New("file_content: cannot read the file")
			}
			return string(b), nil
		}),
	}
}

func takeString(out *string) exec.ArgumentTransmuter {
	return func(v *exec.Value) error { *out = v.String(); return nil }
}

func takeInt(out *int) exec.ArgumentTransmuter {
	return func(v *exec.Value) error {
		if !v.IsInteger() {
			return errors.New("expected an integer")
		}
		*out = v.Integer()
		return nil
	}
}

func str2value(name string, f func(string) (any, error)) exec.FilterFunction {
	return func(e *exec.Evaluator, in *exec.Value, p *exec.VarArgs) *exec.Value {
		if in.IsError() {
			return in
		}
		if err := p.Take(); err != nil {
			return exec.AsValue(exec.ErrInvalidCall(err))
		}
		v, err := f(in.String())
		if err != nil {
			return exec.AsValue(fmt.Errorf("%s: %w", name, err))
		}
		return exec.AsValue(v)
	}
}

// indentFilter indents every non-empty line by n spaces, as Helm does.
// nindent starts with a newline.
func indentFilter(newline bool) exec.FilterFunction {
	return func(e *exec.Evaluator, in *exec.Value, p *exec.VarArgs) *exec.Value {
		if in.IsError() {
			return in
		}
		var n int
		if err := p.Take(exec.PositionalArgument("width", nil, takeInt(&n))); err != nil {
			return exec.AsValue(exec.ErrInvalidCall(err))
		}
		if n < 0 || n > 1000 {
			return exec.AsValue(errors.New("indent: width out of range"))
		}
		pad := strings.Repeat(" ", n)
		lines := strings.Split(in.String(), "\n")
		for i, l := range lines {
			if l != "" {
				lines[i] = pad + l
			}
		}
		s := strings.Join(lines, "\n")
		if newline {
			s = "\n" + s
		}
		return exec.AsValue(s)
	}
}

// plain turns gonja's values into ones that marshal.
func plain(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = plain(e)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = plain(e)
		}
		return l
	case *exec.Value:
		return plain(x.Interface())
	}
	return v
}

// UnmarshalJSON keeps whole numbers whole: 3, not 3.0.
func UnmarshalJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("data after the value")
	}
	p := v.(*any)
	*p = Numbers(*p)
	return nil
}

func Numbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	case map[string]any:
		for k, e := range x {
			x[k] = Numbers(e)
		}
	case []any:
		for i, e := range x {
			x[i] = Numbers(e)
		}
	}
	return v
}
