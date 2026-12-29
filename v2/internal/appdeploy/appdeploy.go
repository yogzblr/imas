// Package appdeploy runs app deploy workflows in the agent's child process.
// Stream C implements it (step 8a and the plan walk of 8d).
package appdeploy

import (
	"context"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/notbuilt"
)

func init() {
	actions.Register(actions.AppDeploy, func(context.Context, actions.Request) actions.Response {
		return actions.Fail(notbuilt.Error("appdeploy"))
	})
}
