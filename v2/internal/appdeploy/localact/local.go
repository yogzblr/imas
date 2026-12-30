// Package localact holds the step actions that run on the agent's own host:
// shell, http, run_sql, download, file, git, template and config-patch. Each
// registers itself with the appdeploy action registry.
package localact

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

// action is an action with typed arguments. Check refuses unknown fields and
// missing required ones; it runs before any template is rendered.
type action[T any] struct {
	required []string
	run      func(ctx context.Context, env registry.Env, a T) (registry.Output, error)
}

func (x action[T]) Check(with map[string]any) error {
	var t T
	if err := registry.CheckKeys(with, &t); err != nil {
		return err
	}
	for _, k := range x.required {
		if _, ok := with[k]; !ok {
			return fmt.Errorf("missing field %q", k)
		}
	}
	return nil
}

func (x action[T]) Run(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	var t T
	if err := decode(with, &t); err != nil {
		return registry.Output{}, err
	}
	return x.run(ctx, env, t)
}

func register[T any](name string, required []string, run func(context.Context, registry.Env, T) (registry.Output, error)) {
	registry.Register(name, action[T]{required: required, run: run})
}

// decode is registry.Decode with one leniency: templates produce text, so a
// string given for a number or a boolean field is converted, and a number or
// boolean given for a string field is written out.
func decode(with map[string]any, v any) error {
	if err := registry.CheckKeys(with, v); err != nil {
		return err
	}
	loosen(with, reflect.TypeOf(v))
	return registry.Decode(with, v)
}

func loosen(v any, t reflect.Type) any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		for _, f := range reflect.VisibleFields(t) {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if x, ok := m[name]; ok && f.IsExported() && name != "" {
				m[name] = loosen(x, f.Type)
			}
		}
	case reflect.Slice:
		if l, ok := v.([]any); ok {
			for i := range l {
				l[i] = loosen(l[i], t.Elem())
			}
		}
	case reflect.Map:
		if m, ok := v.(map[string]any); ok {
			for k := range m {
				m[k] = loosen(m[k], t.Elem())
			}
		}
	case reflect.Int, reflect.Int64, reflect.Int32:
		if s, ok := v.(string); ok {
			if i, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
				return i
			}
		}
	case reflect.Bool:
		if s, ok := v.(string); ok {
			if b, err := strconv.ParseBool(strings.TrimSpace(s)); err == nil {
				return b
			}
		}
	case reflect.String:
		switch x := v.(type) {
		case int, int64, float64, bool:
			return fmt.Sprint(x)
		}
	}
	return v
}

// Rendering gives the template action what the engine renders with.
type Rendering struct {
	// Render renders text with the workflow's delimiters, filters and context
	// (params, steps, manifest_dir, env) plus vars.
	Render func(text string, vars map[string]any) (string, error)
}

type renderKey struct{}

// WithRendering returns a context that carries r to the template action.
func WithRendering(ctx context.Context, r Rendering) context.Context {
	return context.WithValue(ctx, renderKey{}, r)
}

// abs resolves a path from a workflow: relative paths start in the bundle.
func abs(env registry.Env, p string) (string, error) {
	if p == "" {
		return "", errors.New("path is empty")
	}
	if strings.ContainsRune(p, 0) {
		return "", errors.New("path holds a NUL byte")
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p), nil
	}
	return filepath.Join(env.ManifestDir, p), nil
}

// writeTo is abs for a path a step writes to: one inside a tree that was filled
// from an archive or a repository must not leave it through a link.
func writeTo(env registry.Env, p string) (string, error) {
	p, err := abs(env, p)
	if err != nil {
		return "", err
	}
	return p, env.Trees.Check(p)
}

// mkdirAll is os.MkdirAll with the check of writeTo.
func mkdirAll(env registry.Env, p string, mode os.FileMode) error {
	if err := env.Trees.Check(filepath.Clean(p)); err != nil {
		return err
	}
	return os.MkdirAll(p, mode)
}

// bundleRoot opens the bundle directory for reads that must stay inside it.
func readFileFrom(env registry.Env, p string) ([]byte, error) {
	if filepath.IsAbs(p) {
		return os.ReadFile(p)
	}
	root, err := os.OpenRoot(env.ManifestDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(filepath.ToSlash(p))
}

// writeFileAtomic writes next to the target and renames, so a reader never sees
// half a file, and keeps an existing file's mode unless mode is given.
func writeFileAtomic(env registry.Env, path string, data []byte, mode os.FileMode) error {
	if err := env.Trees.Check(filepath.Clean(path)); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".imas-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil && !isWindows() {
		return err
	}
	return os.Rename(tmp, path)
}

// jsonOutput is a step output that is a JSON document.
func jsonOutput(v any) (registry.Output, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return registry.Output{}, err
	}
	return registry.Output{Stdout: string(b)}, nil
}

// readLimited reads at most n bytes and fails if there is more.
func readLimited(r io.Reader, n int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, n+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > n {
		return nil, fmt.Errorf("more than %d bytes", n)
	}
	return b, nil
}
