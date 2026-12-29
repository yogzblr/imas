// Package schemas holds one JSON Schema per job payload and validates payloads
// against them. The agent and jobctl use the same check.
package schemas

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

//go:embed *.json
var files embed.FS

// Names of the schemas.
const (
	ActionShell  = "action-shell"
	ActionHTTP   = "action-http"
	ActionRunSQL = "action-run_sql"
	ActionGoss   = "action-goss"
	AppDeploy    = "appdeploy"
	Cancel       = "cancel"
)

var compiled = sync.OnceValues(func() (map[string]*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	entries, err := files.ReadDir(".")
	if err != nil {
		return nil, err
	}
	out := map[string]*jsonschema.Schema{}
	for _, e := range entries {
		data, err := files.ReadFile(e.Name())
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		url := "embed:///" + e.Name()
		if err := c.AddResource(url, doc); err != nil {
			return nil, err
		}
		s, err := c.Compile(url)
		if err != nil {
			return nil, err
		}
		out[strings.TrimSuffix(e.Name(), ".json")] = s
	}
	return out, nil
})

// Validate checks data, one JSON value without duplicate keys, against the
// named schema. Errors name fields and rules and never quote a value.
func Validate(name string, data []byte) error {
	all, err := compiled()
	if err != nil {
		return err
	}
	s, ok := all[name]
	if !ok {
		return fmt.Errorf("no schema %q", name)
	}
	if err := noDuplicates(data); err != nil {
		return err
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return errors.New("payload is not valid JSON")
	}
	err = s.Validate(v)
	var invalid *jsonschema.ValidationError
	if errors.As(err, &invalid) {
		var problems []string
		describe(invalid, &problems)
		slices.Sort(problems)
		return fmt.Errorf("payload does not match %s: %s", name, strings.Join(slices.Compact(problems), "; "))
	}
	return err
}

// describe collects the innermost failures.
func describe(e *jsonschema.ValidationError, out *[]string) {
	if len(e.Causes) > 0 {
		for _, c := range e.Causes {
			describe(c, out)
		}
		return
	}
	at := "/" + strings.Join(e.InstanceLocation, "/")
	var what string
	switch k := e.ErrorKind.(type) {
	case *kind.AdditionalProperties:
		what = "unknown field " + strings.Join(k.Properties, ", ")
	case *kind.Required:
		what = "missing " + strings.Join(k.Missing, ", ")
	default:
		what = "fails " + strings.Join(k.KeywordPath(), "/")
	}
	*out = append(*out, at+": "+what)
}

// noDuplicates refuses a repeated object key, which decoders resolve in
// different ways, and anything after the value.
func noDuplicates(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	bad := errors.New("payload is not valid JSON")
	var walk func(depth int) error
	walk = func(depth int) error {
		if depth > 64 {
			return errors.New("payload is nested too deeply")
		}
		tok, err := dec.Token()
		if err != nil {
			return bad
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		seen := map[string]bool{}
		for dec.More() {
			if delim == '{' {
				kt, err := dec.Token()
				if err != nil {
					return bad
				}
				k, _ := kt.(string)
				if seen[k] {
					return errors.New("payload repeats a key")
				}
				seen[k] = true
			}
			if err := walk(depth + 1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return bad
		}
		return nil
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return bad
	}
	return nil
}
