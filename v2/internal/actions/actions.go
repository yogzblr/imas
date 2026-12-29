// Package actions holds the things the agent can do. An action runs in the
// executor child process, never in the agent core.
package actions

import (
	"context"
	"encoding/json"
	"fmt"
)

// MaxOutput bounds what one job returns, well inside the 5 MB record limit.
const MaxOutput = 1 << 20

// Request is the decrypted job payload.
type Request struct {
	Action string          `json:"action"`
	With   json.RawMessage `json:"with"`
}

// Response is what the child hands back to the core.
type Response struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout,omitempty"`
	Stderr    string `json:"stderr,omitempty"`
	Error     string `json:"error,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

type Func func(context.Context, json.RawMessage) Response

var registry = map[string]Func{"shell": shell}

// Run dispatches one request.
func Run(ctx context.Context, req Request) Response {
	f, ok := registry[req.Action]
	if !ok {
		return Response{ExitCode: -1, Error: fmt.Sprintf("unknown action %q", req.Action)}
	}
	return f(ctx, req.With)
}
