// Package actions holds the things the agent can do. An action runs in the
// executor child process, never in the agent core. Each action registers
// itself from its own package.
package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxOutput bounds the text one job returns, and MaxBody the whole response,
// which leaves room for base64 and the record around it (decision 122).
const (
	MaxOutput = 1 << 20
	MaxBody   = 3_500_000
)

// AppDeploy is the name an appdeploy job runs under, and the name it needs in
// the agent's allowlist.
const AppDeploy = "appdeploy"

// Request is what the core hands the child. For a job of type "action" it is
// the decrypted payload; for "appdeploy", With is the whole payload.
type Request struct {
	Action string          `json:"action"`
	With   json.RawMessage `json:"with"`
	// Job is filled in by the core, never taken from a payload.
	Job Job `json:"job"`
}

// Job is what an action may know about the job it runs for.
type Job struct {
	ID      string `json:"id"`
	Attempt int    `json:"attempt"`
	// Allowed is the agent's allowlist.
	Allowed []string `json:"allowed,omitempty"`
	// Dir is the job's own directory. Empty until step 3 is built.
	Dir string `json:"dir,omitempty"`
}

// Response is what the child hands back to the core.
type Response struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	Error    string `json:"error,omitempty"`
	// Output is an action's structured result.
	Output    json.RawMessage `json:"output,omitempty"`
	Truncated bool            `json:"truncated,omitempty"`
}

// Fail is the response for an action that could not be carried out.
func Fail(err error) Response { return Response{ExitCode: -1, Error: err.Error()} }

type Func func(context.Context, Request) Response

var registry = map[string]Func{}

// Register adds an action. It is called from init functions.
func Register(name string, f Func) {
	if _, dup := registry[name]; dup || name == "" || f == nil {
		panic(fmt.Sprintf("actions: bad registration of %q", name))
	}
	registry[name] = f
}

// Run dispatches one request.
func Run(ctx context.Context, req Request) Response {
	f, ok := registry[req.Action]
	if !ok {
		return Fail(fmt.Errorf("unknown action %q", req.Action))
	}
	return f(ctx, req)
}

// Decode reads an action's arguments, refusing unknown fields and trailing
// data.
func Decode(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the arguments")
	}
	return nil
}
