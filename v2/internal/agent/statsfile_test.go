package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/agentstats"
	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
	"github.com/yogzblr/imas/v2/internal/settings"
)

// An agent that cannot keep its stats file logs it and carries on, and
// Memory's report says that restarts and last_exit cannot be trusted.
func TestServeCarriesOnWhenTheStatsFileCannotBeKept(t *testing.T) {
	f := newFixture(t)
	f.c.Inbox, f.c.Outbox = filepath.Join(f.c.StateDir, "in"), filepath.Join(f.c.StateDir, "out")
	f.c.HealthFile = filepath.Join(f.c.StateDir, "health.json")
	// The lock file's directory is a regular file, so no directory can be made.
	blocker := filepath.Join(f.c.StateDir, "blocker")
	if err := os.MkdirAll(f.c.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.c.LockFile = filepath.Join(blocker, "agent.lock")
	f.c.Limits = &settings.Limits{}
	var logs bytes.Buffer
	log := joblog.New(&logs, "", 0, &secret.Masker{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, f.c, f.executorF, log) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(f.c.HealthFile); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("Serve stopped: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("Serve did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if !bytes.Contains(logs.Bytes(), []byte("agent stats")) {
		t.Errorf("the failure was not logged: %s", logs.String())
	}
}

func TestMemoryTrackerReportsItsProblem(t *testing.T) {
	tr := agentstats.Memory(nil)
	tr.Problem("stats_file")
	tr.Problem("stats_file")
	s := tr.Snapshot()
	if len(s.Problems) != 1 || s.Problems[0] != "stats_file" || s.LastExit != nil || s.Restarts != 0 {
		t.Fatalf("%+v", s)
	}
	if err := tr.End(agentstats.Stop); err != nil {
		t.Fatal(err)
	}
}
