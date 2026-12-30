package agent

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/envelope"
	"github.com/yogzblr/imas/v2/internal/lock"
)

// A job that expires while it waits for the lock does not run.
func TestExpiredWhileWaitingForLock(t *testing.T) {
	f := newFixture(t)
	f.c.LockFile = filepath.Join(f.c.StateDir, "agent.lock")
	rec := f.record(t, echo)
	update, err := lock.Exclusive(context.Background(), f.c.LockFile)
	if err != nil {
		t.Fatal(err)
	}
	// The clock passes exp while the lock is held.
	calls := make(chan struct{}, 16)
	late := make(chan struct{})
	r := NewRunner(f.c, f.executorF, func() time.Time {
		select {
		case <-late:
			return f.job.Expires.Add(time.Second)
		default:
			calls <- struct{}{}
			return time.Now()
		}
	})
	go func() {
		<-calls // the check on arrival
		<-calls // started_at
		close(late)
		update.Unlock()
	}()
	out, err := r.Handle(context.Background(), rec, envelope.LaneExecutor)
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := f.open(t, out); res.Status != "failed" {
		t.Errorf("status %s", res.Status)
	}
	if f.ran != 0 {
		t.Error("an expired job ran")
	}
}

// A job may not be valid for longer than the agent allows.
func TestMaxJobValidity(t *testing.T) {
	for _, tc := range []struct {
		valid   time.Duration
		setting int
		refused bool
	}{
		{valid: 24 * time.Hour},
		{valid: 24*time.Hour + time.Second, refused: true},
		{valid: 100 * 365 * 24 * time.Hour, refused: true},
		{valid: 2 * time.Hour, setting: 3600, refused: true},
		{valid: 48 * time.Hour, setting: 172800},
	} {
		f := newFixture(t)
		f.c.MaxJobValiditySeconds = tc.setting
		f.job.Expires = f.job.NotBefore.Add(tc.valid)
		r := NewRunner(f.c, f.executorF, nil)
		_, err := r.Handle(context.Background(), f.record(t, echo), envelope.LaneExecutor)
		if tc.refused != (err != nil) || tc.refused != (f.ran == 0) {
			t.Errorf("%v with setting %d: ran=%d err=%v", tc.valid, tc.setting, f.ran, err)
		}
	}
}
