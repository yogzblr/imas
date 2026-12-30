package localact

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

type templatePair struct {
	Src  string `json:"src"`
	Dest string `json:"dest"`
}

type templateArgs struct {
	Src       string         `json:"src,omitempty"`
	Dest      string         `json:"dest,omitempty"`
	Templates []templatePair `json:"templates,omitempty"`
	Vars      map[string]any `json:"vars,omitempty"`
}

const maxTemplate = 8 << 20

func init() { register("template", nil, runTemplate) }

// runTemplate renders files from the bundle with the workflow's delimiters,
// filters and context, plus vars. The result is written with mode 0600: it may
// hold secrets, and a later file/chmod step can open it up.
func runTemplate(ctx context.Context, env registry.Env, a templateArgs) (registry.Output, error) {
	pairs := pairsOf(a)
	if len(pairs) == 0 {
		return registry.Output{}, errors.New("template: src and dest, or templates, is required")
	}
	if a.Src != "" && len(a.Templates) > 0 {
		return registry.Output{}, errors.New("template: give src and dest, or templates, not both")
	}
	r, ok := ctx.Value(renderKey{}).(Rendering)
	if !ok {
		return registry.Output{}, errors.New("template: no rendering context")
	}
	for _, p := range pairs {
		if p.Src == "" || p.Dest == "" {
			return registry.Output{}, errors.New("template: every template needs src and dest")
		}
		dest, err := writeTo(env, p.Dest)
		if err != nil {
			return registry.Output{}, fmt.Errorf("template: dest: %w", err)
		}
		data, err := readFileFrom(env, p.Src)
		if err != nil {
			return registry.Output{}, fmt.Errorf("template: src: %w", errPath(err))
		}
		if len(data) > maxTemplate {
			return registry.Output{}, errors.New("template: src is too large")
		}
		text, err := r.Render(string(data), a.Vars)
		if err != nil {
			return registry.Output{}, fmt.Errorf("template: %s: %w", p.Src, err)
		}
		mode := os.FileMode(0o600)
		if st, err := os.Stat(dest); err == nil {
			mode = st.Mode().Perm() // an existing file keeps its mode
		}
		if err := writeFileAtomic(env, dest, []byte(text), mode); err != nil {
			return registry.Output{}, fmt.Errorf("template: %w", errPath(err))
		}
	}
	return registry.Output{}, nil
}

func pairsOf(a templateArgs) []templatePair {
	if a.Src != "" || a.Dest != "" {
		return []templatePair{{Src: a.Src, Dest: a.Dest}}
	}
	return a.Templates
}
