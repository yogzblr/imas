//go:build !windows

package agent

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/agentstats"
	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
	"github.com/yogzblr/imas/v2/internal/settings"
)

// A breach that lasts ends the agent with an error (so the service manager
// starts it again) and the next start reports why.
func TestServeEndsOnASustainedBreachAndTheNextStartSaysSo(t *testing.T) {
	old := watchEvery
	watchEvery = 20 * time.Millisecond
	defer func() { watchEvery = old }()

	f := newFixture(t)
	f.c.Inbox, f.c.Outbox = filepath.Join(f.c.StateDir, "in"), filepath.Join(f.c.StateDir, "out")
	f.c.HealthFile = filepath.Join(f.c.StateDir, "health.json")
	f.c.LockFile = filepath.Join(f.c.StateDir, "agent.lock")
	// Every process has more than one open file.
	f.c.Limits = &settings.Limits{WatchdogHandles: 1, WatchdogSustainSecs: 1}
	var logs bytes.Buffer
	log := joblog.New(&logs, "", 0, &secret.Masker{})

	done := make(chan error, 1)
	go func() { done <- Serve(context.Background(), f.c, f.executorF, log) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrWatchdog) {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the watchdog did not end the agent")
	}
	tr, err := agentstats.Begin(f.c.LockFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := tr.Snapshot()
	if s.LastExit == nil || *s.LastExit != agentstats.Watchdog || s.Restarts != 1 {
		t.Fatalf("report after the restart: %+v", s)
	}
}

// With no threshold the watchdog is off, and stopping the agent is a "stop".
func TestServeStopIsReportedAsStop(t *testing.T) {
	f := newFixture(t)
	f.c.Inbox, f.c.Outbox = filepath.Join(f.c.StateDir, "in"), filepath.Join(f.c.StateDir, "out")
	f.c.HealthFile = filepath.Join(f.c.StateDir, "health.json")
	f.c.LockFile = filepath.Join(f.c.StateDir, "agent.lock")
	f.c.Limits = &settings.Limits{}
	log := joblog.New(&bytes.Buffer{}, "", 0, &secret.Masker{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, f.c, f.executorF, log) }()
	waitFor(t, "health file", func() bool { return exists(f.c.HealthFile) })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	tr, _ := agentstats.Begin(f.c.LockFile, nil)
	if s := tr.Snapshot(); s.LastExit == nil || *s.LastExit != agentstats.Stop {
		t.Fatalf("%+v", s)
	}
}
