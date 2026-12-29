package agent

import (
	"context"
	"errors"

	"github.com/yogzblr/imas/v2/internal/actions"
)

const ChildCommand = "__exec"

// SelfExecutor is not built for Windows yet: without a Job Object the process
// tree cannot be stopped reliably, so nothing is run.
func SelfExecutor(context.Context, actions.Request) (actions.Response, error) {
	return actions.Response{}, errors.New("running jobs on Windows is not supported yet")
}
