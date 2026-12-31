package appdeploy

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/yogzblr/imas/v2/internal/appdeploy/tmpl"
)

// The workflow file is read as YAML first and templates are rendered into the
// strings it holds, one string at a time. Rendered text is never read as YAML
// or as a template again, so nothing a template produces, whatever it reads,
// can add a job, a step or a field.

// rawWorkflow is a workflow file before any template is rendered. It mirrors
// Workflow; fields that are not strings stay YAML nodes so that a template can
// give their value.
type rawWorkflow struct {
	Name string   `yaml:"name"`
	Jobs []rawJob `yaml:"jobs"`
}

type rawJob struct {
	Name  string    `yaml:"name"`
	Needs []string  `yaml:"needs"`
	When  yaml.Node `yaml:"when"`
	Steps []rawStep `yaml:"steps"`
}

type rawStep struct {
	Name         string         `yaml:"name"`
	Uses         string         `yaml:"uses"`
	With         map[string]any `yaml:"with"`
	Output       string         `yaml:"output"`
	IgnoreErrors yaml.Node      `yaml:"ignore_errors"`
	Retries      yaml.Node      `yaml:"retries"`
	RetryDelay   string         `yaml:"retry_delay"`
	Timeout      string         `yaml:"timeout"`
	When         yaml.Node      `yaml:"when"`
	ForEach      yaml.Node      `yaml:"for_each"`
}

// loadWorkflow reads the workflow text, renders every field but the steps'
// with and the when fields, which are rendered just before they are used, and
// checks the result.
func (e *engine) loadWorkflow(data string) (*Workflow, error) {
	var raw rawWorkflow
	if err := strictYAML([]byte(data), &raw); err != nil {
		if e.render.HasDelimiters(data) {
			return nil, fmt.Errorf("appdeploy: workflow: %w (the file is read as YAML before templates are rendered: quote a value that starts with a template, and use block tags only inside a value)", err)
		}
		return nil, fmt.Errorf("appdeploy: workflow: %w", err)
	}

	// Outside with there are no steps yet, and no secrets: these strings are
	// names and limits, which are logged and reported.
	ctx := e.context(nil)
	params := ctx["params"].(map[string]any)
	for name := range e.o.Secrets {
		delete(params, name)
	}
	field := func(what, s string) (string, error) {
		if err := e.checkTemplate(s); err != nil {
			return "", fmt.Errorf("appdeploy: workflow: %s: %w", what, err)
		}
		out, err := e.render.Render(s, ctx)
		if err != nil {
			return "", fmt.Errorf("appdeploy: workflow: %s: %w (steps, secrets and item are not available here)", what, err)
		}
		return out, nil
	}
	// These say what runs and in which order, so they are written out.
	fixed := func(what, s string) error {
		if e.render.HasDelimiters(s) {
			return fmt.Errorf("appdeploy: workflow: %s may not be a template", what)
		}
		return nil
	}
	scalar := func(what string, n yaml.Node, out any, parse func(string) error) error {
		if n.Kind == 0 {
			return nil
		}
		if n.Kind == yaml.ScalarNode && n.Tag == "!!str" && e.render.HasDelimiters(n.Value) {
			s, err := field(what, n.Value)
			if err != nil {
				return err
			}
			if err := parse(strings.TrimSpace(s)); err != nil {
				return fmt.Errorf("appdeploy: workflow: %s does not render to a valid value", what)
			}
			return nil
		}
		if err := n.Decode(out); err != nil {
			return fmt.Errorf("appdeploy: workflow: %s has the wrong type", what)
		}
		return nil
	}

	w := &Workflow{}
	var err error
	if w.Name, err = field("name", raw.Name); err != nil {
		return nil, err
	}
	for _, rj := range raw.Jobs {
		j := Job{Needs: rj.Needs}
		if j.Name, err = field("job name", rj.Name); err != nil {
			return nil, err
		}
		for _, n := range rj.Needs {
			if err := fixed("needs", n); err != nil {
				return nil, err
			}
		}
		if j.When, err = e.loadWhen(rj.When); err != nil {
			return nil, fmt.Errorf("appdeploy: workflow: job %q: when: %w", j.Name, err)
		}
		for _, rs := range rj.Steps {
			s := Step{Uses: rs.Uses, With: rs.With, Output: rs.Output}
			if err := fixed("uses", rs.Uses); err != nil {
				return nil, err
			}
			if err := fixed("output", rs.Output); err != nil {
				return nil, err
			}
			if s.Name, err = field("step name", rs.Name); err != nil {
				return nil, err
			}
			if s.RetryDelay, err = field("retry_delay", rs.RetryDelay); err != nil {
				return nil, err
			}
			if s.Timeout, err = field("timeout", rs.Timeout); err != nil {
				return nil, err
			}
			err = scalar("retries", rs.Retries, &s.Retries, func(v string) (err error) {
				s.Retries, err = strconv.Atoi(v)
				return err
			})
			if err != nil {
				return nil, err
			}
			err = scalar("ignore_errors", rs.IgnoreErrors, &s.IgnoreErrors, func(v string) (err error) {
				s.IgnoreErrors, err = strconv.ParseBool(v)
				return err
			})
			if err != nil {
				return nil, err
			}
			if s.When, err = e.loadWhen(rs.When); err != nil {
				return nil, fmt.Errorf("appdeploy: workflow: step %q: when: %w", s.Name, err)
			}
			if s.ForEach, err = e.loadForEach(rs.ForEach); err != nil {
				return nil, fmt.Errorf("appdeploy: workflow: step %q: for_each: %w", s.Name, err)
			}
			if err := e.checkWith(rs.With, true); err != nil {
				return nil, fmt.Errorf("appdeploy: workflow: step %q: with: %w", s.Name, err)
			}
			j.Steps = append(j.Steps, s)
		}
		w.Jobs = append(w.Jobs, j)
	}
	return w, w.check()
}

// checkTemplate finds, before anything runs, a string that is not a template
// that can be rendered on its own.
func (e *engine) checkTemplate(s string) error {
	for _, inner := range e.render.BlockTags(s) {
		if tmpl.StepsRef.MatchString(inner) {
			return errors.New("a block tag may not use steps; use them in a variable tag")
		}
	}
	return e.render.Validate(s)
}

// checkWith checks the templates of a with block. A field's name is never a
// template; a key of a map below it may be.
func (e *engine) checkWith(v any, top bool) error {
	switch x := v.(type) {
	case string:
		return e.checkTemplate(x)
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			if e.render.HasDelimiters(k) {
				if top {
					return errors.New("a field name may not be a template")
				}
				if err := e.checkTemplate(k); err != nil {
					return err
				}
			}
			if err := e.checkWith(x[k], false); err != nil {
				return err
			}
		}
	case []any:
		for _, i := range x {
			if err := e.checkWith(i, false); err != nil {
				return err
			}
		}
	}
	return nil
}
