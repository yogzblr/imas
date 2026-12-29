// Package httpx is the "http" action, also used by appdeploy. Stream B
// implements Run (step 5).
package httpx

import (
	"context"
	"encoding/json"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/notbuilt"
)

// Args matches schemas/action-http.json. There is deliberately no option to
// skip TLS verification.
type Args struct {
	Method         string            `json:"method,omitempty"`
	URL            string            `json:"url"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           string            `json:"body,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	// CAPEM, if set, is trusted instead of the system roots.
	CAPEM        string `json:"ca_pem,omitempty"`
	ExpectStatus []int  `json:"expect_status,omitempty"`
	BodyContains string `json:"body_contains,omitempty"`
	// Extract maps a name to a gjson path in the response body.
	Extract map[string]string `json:"extract,omitempty"`
}

type Result struct {
	Status     int               `json:"status"`
	Body       string            `json:"body"`
	Truncated  bool              `json:"truncated,omitempty"`
	Extracted  map[string]string `json:"extracted,omitempty"`
	DurationMS int64             `json:"duration_ms"`
}

// Run makes the request. A failed expectation is an error, returned together
// with the result. Errors must not echo headers, bodies or the URL's user info.
func Run(ctx context.Context, a Args) (Result, error) {
	return Result{}, notbuilt.Error("http")
}

func init() { actions.Register("http", action) }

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
	return actions.Response{Output: out}
}
