package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/agentstats"
	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
	"github.com/yogzblr/imas/v2/internal/settings"
)

// brokenLock is a lock path that cannot be opened: a directory.
func brokenLock(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "agent.lock")
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// A lock error is told once (not every tick), the watchdog keeps trying, and
// stopping the agent still ends it without a result.
func TestWatchdogReportsALockErrorAndKeepsTrying(t *testing.T) {
	var clock atomic.Int64
	var told atomic.Int32
	w := &watchdog{
		limits:   settings.Limits{WatchdogHandles: 1, WatchdogSustainSecs: 1},
		lockFile: brokenLock(t),
		sample:   func() (int64, int) { return 0, 1000 },
		every:    time.Millisecond,
		now:      func() time.Time { return time.Unix(clock.Load(), 0) },
		onError:  func(error) { told.Add(1) },
	}
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan bool, 1)
	go func() { got <- w.Wait(ctx) == nil }()
	time.Sleep(20 * time.Millisecond)
	clock.Add(10) // the breach has lasted
	deadline := time.Now().Add(5 * time.Second)
	for told.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // many ticks with the same error
	if n := told.Load(); n != 1 {
		t.Fatalf("told %d times", n)
	}
	cancel()
	select {
	case isNil := <-got:
		if !isNil {
			t.Fatal("a lock was returned")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not end with the agent")
	}
}

// In Serve the error is logged and the report carries it.
func TestServeReportsAWatchdogLockFailure(t *testing.T) {
	old := watchEvery
	watchEvery = 20 * time.Millisecond
	defer func() { watchEvery = old }()
	var tracker atomic.Pointer[agentstats.Tracker]
	statsHook = func(tr *agentstats.Tracker) { tracker.Store(tr) }
	defer func() { statsHook = nil }()

	f := newFixture(t)
	f.c.Inbox, f.c.Outbox = filepath.Join(f.c.StateDir, "in"), filepath.Join(f.c.StateDir, "out")
	f.c.HealthFile = filepath.Join(f.c.StateDir, "health.json")
	f.c.LockFile = brokenLock(t)
	f.c.Limits = &settings.Limits{WatchdogHandles: 1, WatchdogSustainSecs: 1}
	var logs bytes.Buffer
	log := joblog.New(&logs, "", 0, &secret.Masker{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, f.c, f.executorF, log) }()

	has := func() bool {
		tr := tracker.Load()
		if tr == nil {
			return false
		}
		for _, p := range tr.Snapshot().Problems {
			if p == "watchdog_lock_failed" {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(20 * time.Second)
	for !has() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	ok := has()
	cancel()
	<-done
	if !ok {
		t.Fatal("the report does not say that the watchdog cannot restart the agent")
	}
	if !bytes.Contains(logs.Bytes(), []byte("watchdog: cannot take the agent lock")) {
		t.Errorf("not logged: %s", logs.String())
	}
}
