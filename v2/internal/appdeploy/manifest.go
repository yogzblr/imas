package appdeploy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Manifest is manifest.yaml at the root of a bundle.
type Manifest struct {
	Name               string               `yaml:"name"`
	Version            string               `yaml:"version"`
	Description        string               `yaml:"description"`
	DefaultWorkflow    string               `yaml:"default_workflow"`
	TemplateDelimiters string               `yaml:"template_delimiters"`
	Params             map[string]ParamSpec `yaml:"params"`
	Workflows          map[string]string    `yaml:"workflows"`
}

// ParamSpec declares one parameter.
type ParamSpec struct {
	Type        string `yaml:"type"`
	Required    bool   `yaml:"required"`
	Default     any    `yaml:"default"`
	Description string `yaml:"description"`
}

var nameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// strictYAML decodes one document and refuses unknown fields and extra
// documents. yaml.v3 itself refuses duplicate keys.
func strictYAML(data []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("the file is empty")
		}
		return errors.New(firstLine(err))
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("more than one YAML document")
	}
	return nil
}

// LoadManifest reads and checks manifest.yaml in dir.
func LoadManifest(dir string) (*Manifest, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	data, err := root.ReadFile("manifest.yaml")
	if err != nil {
		return nil, errors.New("appdeploy: bundle: no manifest.yaml")
	}
	var m Manifest
	if err := strictYAML(data, &m); err != nil {
		return nil, fmt.Errorf("appdeploy: manifest.yaml: %w", err)
	}
	if err := m.validate(root); err != nil {
		return nil, fmt.Errorf("appdeploy: manifest.yaml: %w", err)
	}
	return &m, nil
}

func (m *Manifest) validate(root *os.Root) error {
	switch {
	case m.Name == "":
		return errors.New("name is required")
	case m.Version == "":
		return errors.New("version is required")
	case len(m.Workflows) == 0:
		return errors.New("at least one workflow is required")
	}
	switch m.TemplateDelimiters {
	case "", "default", "alternative":
	default:
		return fmt.Errorf("template_delimiters %q is not default or alternative", m.TemplateDelimiters)
	}
	for name, spec := range m.Params {
		if !nameRe.MatchString(name) {
			return fmt.Errorf("parameter name %q is not a plain identifier", name)
		}
		switch spec.Type {
		case "string", "int", "bool", "list":
		default:
			return fmt.Errorf("parameter %q: type %q is not string, int, bool or list", name, spec.Type)
		}
		if spec.Default != nil {
			if _, err := coerce(spec.Type, spec.Default); err != nil {
				return fmt.Errorf("parameter %q: default: %w", name, err)
			}
		}
	}
	for name, file := range m.Workflows {
		if name == "" || file == "" {
			return errors.New("a workflow needs a name and a file")
		}
		info, err := root.Stat(filepath.ToSlash(file))
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("workflow %q: file %q is missing", name, file)
		}
	}
	if m.DefaultWorkflow != "" {
		if _, ok := m.Workflows[m.DefaultWorkflow]; !ok {
			return fmt.Errorf("default_workflow %q is not a workflow", m.DefaultWorkflow)
		}
	}
	return nil
}

// Alternative reports whether templates use {< >} delimiters.
func (m *Manifest) Alternative() bool { return m.TemplateDelimiters == "alternative" }

// ResolveWorkflow picks the requested workflow, or the default.
func (m *Manifest) ResolveWorkflow(name string) (string, string, error) {
	if name == "" {
		name = m.DefaultWorkflow
	}
	if name == "" && len(m.Workflows) == 1 {
		name = slices.Collect(maps.Keys(m.Workflows))[0]
	}
	file, ok := m.Workflows[name]
	if !ok {
		return "", "", fmt.Errorf("appdeploy: workflow %q is not in the manifest", name)
	}
	return name, file, nil
}

// BindParams applies defaults to the given values, requires the required
// ones, and checks each value against its type. A name the manifest does not
// declare is refused. The result holds int64, bool, string and []any.
func (m *Manifest) BindParams(given map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(given)) {
		if _, ok := m.Params[name]; !ok {
			return nil, fmt.Errorf("appdeploy: parameter %q is not declared in the manifest", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(m.Params)) {
		spec := m.Params[name]
		v, ok := given[name]
		if !ok {
			if spec.Default != nil {
				v, ok = spec.Default, true
			} else if spec.Required {
				return nil, fmt.Errorf("appdeploy: parameter %q is required", name)
			} else {
				continue
			}
		}
		c, err := coerce(spec.Type, v)
		if err != nil {
			return nil, fmt.Errorf("appdeploy: parameter %q: %w", name, err)
		}
		out[name] = c
	}
	return out, nil
}

// coerce checks v against a parameter type. Errors never quote the value.
func coerce(typ string, v any) (any, error) {
	switch typ {
	case "string":
		switch x := v.(type) {
		case string:
			return x, nil
		}
		return nil, errors.New("is not a string")
	case "int":
		switch x := v.(type) {
		case int:
			return int64(x), nil
		case int64:
			return x, nil
		case float64:
			if x == float64(int64(x)) {
				return int64(x), nil
			}
		case string:
			if i, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil {
				return i, nil
			}
		}
		return nil, errors.New("is not an integer")
	case "bool":
		switch x := v.(type) {
		case bool:
			return x, nil
		case string:
			if b, err := strconv.ParseBool(strings.TrimSpace(x)); err == nil {
				return b, nil
			}
		}
		return nil, errors.New("is not a boolean")
	case "list":
		switch x := v.(type) {
		case []any:
			return x, nil
		case string:
			// A list given as a string is split on commas.
			var l []any
			for _, part := range strings.Split(x, ",") {
				if part = strings.TrimSpace(part); part != "" {
					l = append(l, part)
				}
			}
			if l == nil {
				l = []any{}
			}
			return l, nil
		}
		return nil, errors.New("is not a list")
	}
	return nil, errors.New("has an unknown type")
}

// Workflow is a parsed workflow file.
type Workflow struct {
	Name string `yaml:"name"`
	Jobs []Job  `yaml:"jobs"`
}

// Job is a named list of steps.
type Job struct {
	Name  string   `yaml:"name"`
	Needs []string `yaml:"needs"`
	// When is a template that says whether the job runs; empty means it does.
	When  string `yaml:"when"`
	Steps []Step `yaml:"steps"`
}

// Step is one action call.
type Step struct {
	Name         string         `yaml:"name"`
	Uses         string         `yaml:"uses"`
	With         map[string]any `yaml:"with"`
	Output       string         `yaml:"output"`
	IgnoreErrors bool           `yaml:"ignore_errors"`
	Retries      int            `yaml:"retries"`
	RetryDelay   string         `yaml:"retry_delay"`
	Timeout      string         `yaml:"timeout"`
	// When is a template that says whether the step runs, for each item if
	// the step has a ForEach.
	When string `yaml:"when"`
	// ForEach names the list the step is repeated over.
	ForEach string `yaml:"for_each"`

	retryDelay time.Duration
	timeout    time.Duration
}

const (
	maxRetries  = 100
	maxJobs     = 1000
	maxSteps    = 10_000
	maxDuration = 24 * time.Hour
)

// check checks the structure of a workflow: names are unique, outputs are
// unique, needs name existing jobs and form no cycle. It also sets the parsed
// durations.
func (w *Workflow) check() error {
	if len(w.Jobs) == 0 {
		return errors.New("appdeploy: workflow: no jobs")
	}
	if len(w.Jobs) > maxJobs {
		return errors.New("appdeploy: workflow: too many jobs")
	}
	jobs := map[string]bool{}
	outputs := map[string]bool{}
	steps := 0
	for i := range w.Jobs {
		j := &w.Jobs[i]
		if j.Name == "" {
			return errors.New("appdeploy: workflow: a job has no name")
		}
		if jobs[j.Name] {
			return fmt.Errorf("appdeploy: workflow: job %q is defined twice", j.Name)
		}
		jobs[j.Name] = true
		if len(j.Steps) == 0 {
			return fmt.Errorf("appdeploy: workflow: job %q has no steps", j.Name)
		}
		seen := map[string]bool{}
		for k := range j.Steps {
			s := &j.Steps[k]
			if steps++; steps > maxSteps {
				return errors.New("appdeploy: workflow: too many steps")
			}
			if s.Name == "" || s.Uses == "" {
				return fmt.Errorf("appdeploy: workflow: job %q: a step needs a name and uses", j.Name)
			}
			if seen[s.Name] {
				return fmt.Errorf("appdeploy: workflow: job %q: step %q is defined twice", j.Name, s.Name)
			}
			seen[s.Name] = true
			if s.Output != "" {
				if !nameRe.MatchString(s.Output) {
					return fmt.Errorf("appdeploy: workflow: job %q: step %q: output %q is not a plain identifier", j.Name, s.Name, s.Output)
				}
				if outputs[s.Output] {
					return fmt.Errorf("appdeploy: workflow: output %q is used twice", s.Output)
				}
				outputs[s.Output] = true
			}
			if s.Retries < 0 || s.Retries > maxRetries {
				return fmt.Errorf("appdeploy: workflow: job %q: step %q: retries out of range", j.Name, s.Name)
			}
			var err error
			if s.retryDelay, err = parseDuration(s.RetryDelay); err != nil {
				return fmt.Errorf("appdeploy: workflow: job %q: step %q: retry_delay: %w", j.Name, s.Name, err)
			}
			if s.timeout, err = parseDuration(s.Timeout); err != nil {
				return fmt.Errorf("appdeploy: workflow: job %q: step %q: timeout: %w", j.Name, s.Name, err)
			}
		}
	}
	for _, j := range w.Jobs {
		for _, n := range j.Needs {
			if !jobs[n] {
				return fmt.Errorf("appdeploy: workflow: job %q needs unknown job %q", j.Name, n)
			}
			if n == j.Name {
				return fmt.Errorf("appdeploy: workflow: job %q needs itself", j.Name)
			}
		}
	}
	layers, err := w.Layers()
	if err != nil {
		return err
	}
	return checkForEach(layers)
}

func parseDuration(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 || d > maxDuration {
		return 0, errors.New("not a duration of at most 24h")
	}
	return d, nil
}

// Layers groups the jobs: every job of a layer needs only jobs of earlier
// layers. A cycle is an error. Order inside a layer is the file's order.
func (w *Workflow) Layers() ([][]*Job, error) {
	done := map[string]bool{}
	left := make([]*Job, len(w.Jobs))
	for i := range w.Jobs {
		left[i] = &w.Jobs[i]
	}
	var layers [][]*Job
	for len(left) > 0 {
		var layer, rest []*Job
		for _, j := range left {
			ready := true
			for _, n := range j.Needs {
				if !done[n] {
					ready = false
					break
				}
			}
			if ready {
				layer = append(layer, j)
			} else {
				rest = append(rest, j)
			}
		}
		if len(layer) == 0 {
			names := make([]string, len(rest))
			for i, j := range rest {
				names[i] = j.Name
			}
			return nil, fmt.Errorf("appdeploy: workflow: jobs form a cycle: %s", strings.Join(names, ", "))
		}
		for _, j := range layer {
			done[j.Name] = true
		}
		layers = append(layers, layer)
		left = rest
	}
	return layers, nil
}

// firstLine keeps an error to one line. It is shortened only after it has been
// masked (maxErrText).
func firstLine(err error) string {
	s := err.Error()
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}
