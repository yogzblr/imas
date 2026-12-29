// Package configsync fetches signed collector configuration over the agent
// sync API and applies it. Stream F implements it (step 10).
package configsync

import (
	"context"

	"github.com/yogzblr/imas/v2/internal/notbuilt"
	"github.com/yogzblr/imas/v2/internal/settings"
)

// Run is the sync loop that "agent serve" calls. It returns only when ctx ends
// or the settings cannot be used; a failed poll or apply is not a reason to
// return. It runs outside the job lanes and takes cfg.LockFile shared around
// each apply.
func Run(ctx context.Context, cfg settings.ConfigSync) error {
	return notbuilt.Error("configuration sync")
}
