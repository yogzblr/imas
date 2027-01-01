// Package hubschema holds the JSON Schemas of the agent-to-hub HTTP API
// (docs/agent-hub-api.md) and checks a document against one. It is used by the
// test hub (jobctl serve-hub) and by tests; the agent does not import it.
package hubschema

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed *.json
var files embed.FS

const base = "https://imas.invalid/hub/"

var compiled = sync.OnceValues(func() (map[string]*jsonschema.Schema, error) {
	entries, err := files.ReadDir(".")
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	for _, e := range entries {
		data, err := files.ReadFile(e.Name())
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if err := c.AddResource(base+e.Name(), doc); err != nil {
			return nil, err
		}
	}
	out := map[string]*jsonschema.Schema{}
	for _, e := range entries {
		s, err := c.Compile(base + e.Name())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		out[strings.TrimSuffix(e.Name(), ".json")] = s
	}
	return out, nil
})

// Names lists the schemas.
func Names() ([]string, error) {
	all, err := compiled()
	if err != nil {
		return nil, err
	}
	var names []string
	for n := range all {
		names = append(names, n)
	}
	return names, nil
}

// Validate checks data against the named schema.
func Validate(name string, data []byte) error {
	all, err := compiled()
	if err != nil {
		return err
	}
	s, ok := all[name]
	if !ok {
		return fmt.Errorf("no schema %q", name)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return errors.New("not valid JSON")
	}
	if err := s.Validate(v); err != nil {
		var invalid *jsonschema.ValidationError
		if errors.As(err, &invalid) {
			var where []string
			describe(invalid, &where)
			return fmt.Errorf("does not match %s: %s", name, strings.Join(where, "; "))
		}
		return err
	}
	return nil
}

// describe lists where a document fails and which rule, never the values.
func describe(e *jsonschema.ValidationError, out *[]string) {
	if len(e.Causes) > 0 {
		for _, c := range e.Causes {
			describe(c, out)
		}
		return
	}
	*out = append(*out, "/"+strings.Join(e.InstanceLocation, "/")+" fails "+strings.Join(e.ErrorKind.KeywordPath(), "/"))
}
