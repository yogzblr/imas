package appdeploy

// when and for_each: what decides whether a job or a step runs, and how often.
// Neither can add to a workflow. A when renders to true or false and nothing
// else, and the rendered text is not read again. A for_each names a list, and
// its step is repeated once per item; the items are values, available to the
// step's templates as item, and are never read as YAML or as a template.

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	// maxItems bounds one for_each. All the steps of a run, repeats
	// included, are bounded by maxSteps.
	maxItems = 1000
	// maxItemText bounds the item a plan shows.
	maxItemText = 200
)

var forEachRe = regexp.MustCompile(`^(params\.[A-Za-z_][A-Za-z0-9_]*|steps\.[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z0-9_-]+)*)$`)

// loadWhen reads a when: a YAML boolean, or a template that renders to one.
func (e *engine) loadWhen(n yaml.Node) (string, error) {
	if n.Kind == 0 {
		return "", nil
	}
	var v any
	if err := n.Decode(&v); err != nil {
		return "", errors.New("has the wrong type")
	}
	switch x := v.(type) {
	case bool:
		return strconv.FormatBool(x), nil
	case string:
		if !e.render.HasDelimiters(x) {
			return "", errors.New(`is not a template; write the whole condition as one, such as "{{ params.name == 'x' }}"`)
		}
		return x, e.checkTemplate(x)
	}
	return "", errors.New("is not a boolean or a template")
}

// loadForEach reads a for_each: the name of a list, written out.
func (e *engine) loadForEach(n yaml.Node) (string, error) {
	if n.Kind == 0 {
		return "", nil
	}
	var v any
	err := n.Decode(&v)
	s, ok := v.(string)
	if err != nil || !ok || !forEachRe.MatchString(s) {
		return "", errors.New("must name a list, as params.<name> or steps.<output>[.<field>], without template delimiters")
	}
	if name, ok := strings.CutPrefix(s, "params."); ok {
		if spec, declared := e.man.Params[name]; !declared || spec.Type != "list" {
			return "", fmt.Errorf("%q is not a list parameter", name)
		}
	}
	return s, nil
}

// outputOf is the output key a for_each reads, or "" if it reads a parameter.
func outputOf(forEach string) string {
	rest, ok := strings.CutPrefix(forEach, "steps.")
	if !ok {
		return ""
	}
	key, _, _ := strings.Cut(rest, ".")
	return key
}

// checkForEach makes sure every for_each over an output reads one of an
// earlier step: of the same job, or of a job in an earlier layer.
func checkForEach(layers [][]*Job) error {
	earlier := map[string]bool{}
	for _, layer := range layers {
		var made []string
		for _, j := range layer {
			own := map[string]bool{}
			for _, s := range j.Steps {
				if k := outputOf(s.ForEach); k != "" && !earlier[k] && !own[k] {
					return fmt.Errorf("appdeploy: workflow: job %q: step %q: for_each: no earlier step has the output %q", j.Name, s.Name, k)
				}
				if s.Output != "" {
					own[s.Output] = true
					made = append(made, s.Output)
				}
			}
		}
		for _, k := range made {
			earlier[k] = true
		}
	}
	return nil
}

// when renders a condition. item holds "item" in a repeated step and is empty
// otherwise. The error never quotes what was rendered.
func (e *engine) when(expr string, item map[string]any) (bool, error) {
	if expr == "" {
		return true, nil
	}
	ctx := e.context(e.snapshot())
	for k, v := range item {
		ctx[k] = v
	}
	out, err := e.render.Render(expr, ctx)
	if err != nil {
		return false, e.o.Mask.Error(fmt.Errorf("when: %w", err))
	}
	switch strings.ToLower(strings.TrimSpace(out)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, errors.New("when: does not render to true or false")
}

// items resolves a for_each. unset is the output key when the step that would
// have set it was skipped.
func (e *engine) items(forEach string) (list []any, unset string, err error) {
	path := strings.Split(forEach, ".")
	var v any
	if path[0] == "params" {
		p, ok := e.params[path[1]]
		if !ok {
			return nil, "", fmt.Errorf("for_each: %s has no value", forEach)
		}
		v = p
	} else {
		out, ok := e.snapshot()[path[1]]
		if !ok {
			return nil, path[1], nil
		}
		v = out
		for _, field := range path[2:] {
			switch x := v.(type) {
			case map[string]any:
				v, ok = x[field]
			case []any:
				i, nerr := strconv.Atoi(field)
				if ok = nerr == nil && i >= 0 && i < len(x); ok {
					v = x[i]
				}
			default:
				ok = false
			}
			if !ok {
				return nil, "", fmt.Errorf("for_each: %s does not exist", forEach)
			}
		}
	}
	list, ok := v.([]any)
	if !ok {
		return nil, "", fmt.Errorf("for_each: %s is not a list", forEach)
	}
	if len(list) > maxItems {
		return nil, "", fmt.Errorf("for_each: %s has more than %d items", forEach, maxItems)
	}
	return clone(list).([]any), "", nil
}

// clone copies the maps and lists of a value, so that nothing a template does
// to what it is given changes a parameter or an output.
func clone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = clone(e)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = clone(e)
		}
		return l
	}
	return v
}
