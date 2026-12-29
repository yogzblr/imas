package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/yogzblr/imas/v2/internal/actions"
)

// SelfTest is what the updater runs on a staged binary: the configuration has
// been loaded by the caller; the state directory must be writable and the
// binary must be able to start its child and get an answer from it. It runs no
// job and changes nothing.
func SelfTest(ctx context.Context, c Config, run Executor) error {
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(c.StateDir, ".selftest-*")
	if err != nil {
		return err
	}
	if err := errors.Join(f.Close(), os.Remove(f.Name())); err != nil {
		return err
	}
	// An action name that no build registers, so nothing can run.
	resp, err := run(ctx, actions.Request{Action: "selftest", With: json.RawMessage("{}")})
	if err != nil {
		return fmt.Errorf("child: %w", err)
	}
	if resp.ExitCode != -1 || resp.Error != `unknown action "selftest"` {
		return errors.New("child gave an unexpected answer")
	}
	return nil
}
