// Package gossx is the "goss" action. Stream B implements Run (step 7). A goss
// file can run commands, so the agent allows it only by name.
package gossx

import (
	"context"
	"encoding/json"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/notbuilt"
)

// Args matches schemas/action-goss.json: the file and its variables travel in
// the payload.
type Args struct {
	Gossfile string         `json:"gossfile"`
	Vars     map[string]any `json:"vars,omitempty"`
}

// Result is goss's pass and fail report.
type Result struct {
	Passed bool            `json:"passed"`
	Report json.RawMessage `json:"report"`
}

// Run validates the host. A failed validation is a Result with Passed false and
// no error.
func Run(ctx context.Context, a Args) (Result, error) {
	return Result{}, notbuilt.Error("goss")
}

func init() { actions.Register("goss", action) }

func action(ctx context.Context, req actions.Request) actions.Response {
	var a Args
	if err := actions.Decode(req.With, &a); err != nil {
		return actions.Fail(err)
	}
	res, err := Run(ctx, a)
	if err != nil {
		return actions.Fail(err)
	}
	out, err := json.Marshal(res)
	if err != nil {
		return actions.Fail(err)
	}
	r := actions.Response{Output: out}
	if !res.Passed {
		r.ExitCode, r.Error = 1, "goss: validation failed"
	}
	return r
}
