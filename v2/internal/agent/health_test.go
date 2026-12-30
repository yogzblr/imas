package agent

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// An agent that cannot write its health file stays up: under the Windows
// service manager one that exits is not started again.
func TestServeSurvivesAFailedHealthWrite(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	f.c.StateDir = filepath.Join(dir, "state")
	f.c.Inbox, f.c.Outbox = filepath.Join(dir, "inbox"), filepath.Join(dir, "outbox")
	// Nothing can be renamed over a folder that is not empty.
	f.c.HealthFile = filepath.Join(dir, "health.json")
	if err := os.MkdirAll(filepath.Join(f.c.HealthFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, f.c, f.executorF, joblog.New(io.Discard, "", 0, &secret.Masker{})) }()
	select {
	case err := <-done:
		t.Fatalf("serve ended: %v", err)
	// Longer than the write keeps trying.
	case <-time.After(5 * time.Second):
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
