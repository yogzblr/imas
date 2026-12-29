package agent

import (
	"context"

	"github.com/yogzblr/imas/v2/internal/lock"
)

func lockExclusive(ctx context.Context, path string) (*lock.Lock, error) {
	return lock.Exclusive(ctx, path)
}
