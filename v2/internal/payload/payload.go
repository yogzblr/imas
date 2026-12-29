// Package payload turns the clear text of a verified job into what runs,
// after checking it against the schema for its type.
package payload

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/envelope"
	"github.com/yogzblr/imas/v2/schemas"
)

var bySchema = map[string]string{
	"shell": schemas.ActionShell, "http": schemas.ActionHTTP,
	"run_sql": schemas.ActionRunSQL, "goss": schemas.ActionGoss,
}

// Actions are the actions a job of type "action" may name.
func Actions() []string { return []string{"goss", "http", "run_sql", "shell"} }

// Request checks an executor payload and returns the request for the child.
// allowed is the agent's allowlist; an action it does not name is refused.
func Request(jobType string, plain []byte, allowed []string) (actions.Request, error) {
	var req actions.Request
	switch jobType {
	case envelope.TypeAction:
		var peek struct {
			Action string `json:"action"`
		}
		if err := json.Unmarshal(plain, &peek); err != nil {
			return req, errors.New("payload is not a valid request")
		}
		schema, ok := bySchema[peek.Action]
		if !ok {
			return req, errors.New("unknown action")
		}
		if !slices.Contains(allowed, peek.Action) {
			return req, notAllowed(peek.Action)
		}
		if err := schemas.Validate(schema, plain); err != nil {
			return req, err
		}
		// Validate has refused repeated and look-alike keys.
		err := actions.Decode(plain, &req)
		return req, err
	case envelope.TypeAppDeploy:
		if !slices.Contains(allowed, actions.AppDeploy) {
			return req, notAllowed(actions.AppDeploy)
		}
		if err := schemas.Validate(schemas.AppDeploy, plain); err != nil {
			return req, err
		}
		return actions.Request{Action: actions.AppDeploy, With: plain}, nil
	}
	return req, errors.New("unknown job type")
}

func notAllowed(action string) error {
	return errors.New("action " + `"` + action + `"` + " is not allowed on this agent")
}
