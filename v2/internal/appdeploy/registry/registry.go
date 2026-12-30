// Package registry is the seam between the workflow engine and the step
// actions. The engine (stream C) looks actions up; each action registers
// itself from its own package (C's local actions, internal/appdeploy/remote
// and internal/appdeploy/kube).
package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// Env is what a step may use. Ending ctx must stop the action and every
// process or connection it started.
type Env struct {
	// ManifestDir is the unpacked bundle; relative paths start here.
	ManifestDir string
	// WorkDir is for temporary files and is removed with the job.
	WorkDir string
	// Environ is the minimal environment for child processes.
	Environ []string
	// Log takes names and errors only. Mask holds the job's secrets; add any
	// derived secret to it, and pass errors and diffs through it.
	Log  *joblog.Logger
	Mask *secret.Masker
	// Trees holds the directories filled from archives and repositories.
	Trees *Trees
}

// Output is a step's result. Stdout becomes steps.<key>; it is data and is
// never rendered as a template.
type Output struct {
	Stdout string
}

// Action is one value of a step's "uses".
type Action interface {
	// Check rejects a "with" block with unknown or missing fields. It runs for
	// every step before the first one does, so values may still hold
	// unrendered templates. CheckKeys does the unknown-field part.
	Check(with map[string]any) error
	// Run carries out the step with its rendered "with". A non-nil error fails
	// the step; Output may still carry what was produced.
	Run(ctx context.Context, env Env, with map[string]any) (Output, error)
}

// Planner is implemented by actions that can show in plan mode what they would
// change. It must not change anything. A target that cannot be reached is a
// note in the text, not an error.
type Planner interface {
	Plan(ctx context.Context, env Env, with map[string]any) (string, error)
}

var actions = map[string]Action{}

// Register adds an action. It is called from init functions.
func Register(name string, a Action) {
	if _, dup := actions[name]; dup || name == "" || a == nil {
		panic(fmt.Sprintf("registry: bad registration of %q", name))
	}
	actions[name] = a
}

// Get returns the action for a step, if it exists and the agent's allowlist
// names it.
func Get(name string, allowed []string) (Action, error) {
	a, ok := actions[name]
	if !ok {
		return nil, fmt.Errorf("unknown action %q", name)
	}
	if !slices.Contains(allowed, name) {
		return nil, fmt.Errorf("action %q is not allowed on this agent", name)
	}
	return a, nil
}

// Names lists the registered actions.
func Names() []string { return slices.Sorted(maps.Keys(actions)) }

// Decode turns a rendered "with" block into an action's argument struct,
// matching its json tags and refusing unknown fields.
func Decode(with map[string]any, v any) error {
	if err := CheckKeys(with, v); err != nil {
		return err
	}
	data, err := json.Marshal(with)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		// The error would quote the value, which may be a secret.
		return fmt.Errorf("a field has the wrong type")
	}
	return nil
}

// CheckKeys reports a key in with that no json tag of prototype names,
// including in nested structs and slices of structs. Keys match exactly.
func CheckKeys(with map[string]any, prototype any) error {
	return checkKeys("", with, reflect.TypeOf(prototype))
}

func checkKeys(path string, v any, t reflect.Type) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(map[string]any)
		if !ok {
			return nil // a wrong type is reported when the value is decoded
		}
		fields := map[string]reflect.Type{}
		for _, f := range reflect.VisibleFields(t) {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if f.IsExported() && name != "" && name != "-" {
				fields[name] = f.Type
			}
		}
		for _, k := range slices.Sorted(maps.Keys(m)) {
			ft, ok := fields[k]
			if !ok {
				return fmt.Errorf("unknown field %q", path+k)
			}
			if err := checkKeys(path+k+".", m[k], ft); err != nil {
				return err
			}
		}
	case reflect.Slice:
		items, ok := v.([]any)
		if !ok {
			return nil
		}
		for _, item := range items {
			if err := checkKeys(path, item, t.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}
