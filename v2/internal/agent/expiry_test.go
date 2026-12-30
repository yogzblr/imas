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
