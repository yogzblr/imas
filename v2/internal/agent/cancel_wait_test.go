package agent

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/envelope"
	"github.com/yogzblr/imas/v2/internal/lock"
)

func (f *fixture) cancelRecord(t *testing.T, target string) []byte {
	t.Helper()
	job := f.job
	f.job.JobID, f.job.Lane, f.job.Type, f.job.Target = "j-cancel0000000001", "control", "cancel", targetOf(target)
	rec := f.record(t, `{}`)
	f.job = job
	return rec
}

// A cancel that arrives while the target waits for the lock stops it.
func TestCancelWhileTargetWaitsForLock(t *testing.T) {
	f := newFixture(t)
	f.c.LockFile = filepath.Join(f.c.StateDir, "agent.lock")
	update, err := lock.Exclusive(context.Background(), f.c.LockFile)
	if err != nil {
		t.Fatal(err)
	}
	defer update.Unlock()
	ran := false
	r := NewRunner(f.c, func(context.Context, actions.Request) (actions.Response, error) {
		ran = true
		return actions.Response{}, nil
	}, nil)
	target, cancel := f.record(t, echo), f.cancelRecord(t, f.job.JobID)
	done := make(chan []byte, 1)
	go func() {
		out, err := r.Handle(context.Background(), target, envelope.LaneExecutor)
		if err != nil {
			t.Error(err)
		}
		done <- out
	}()
	// Wait until the runner has the job in hand.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		r.mu.Lock()
		held := r.cur != nil
		r.mu.Unlock()
		if held || time.Now().After(deadline) {
			break
		}
	}
	out, err := r.Handle(context.Background(), cancel, envelope.LaneControl)
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := f.open(t, out); res.Status != "succeeded" {
		t.Errorf("cancel: %s", res.Status)
	}
	select {
	case out := <-done: // the update still holds the lock
		if res, _ := f.open(t, out); res.Status != "cancelled" {
			t.Errorf("target: %s", res.Status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the cancelled target is still waiting for the lock")
	}
	if ran {
		t.Error("the target ran")
	}
}

// A target that was queued behind another job when the cancel came does not
// run later.
func TestCancelBeforeTargetArrives(t *testing.T) {
	f := newFixture(t)
	target := f.record(t, echo)
	out, err := f.runner.Handle(context.Background(), f.cancelRecord(t, f.job.JobID), envelope.LaneControl)
	if err != nil {
		t.Fatal(err)
	}
	res, _ := f.open(t, out)
	if res.Status != "failed" || res.Reason == nil || *res.Reason != "not_running" {
		t.Errorf("cancel: %+v", res)
	}
	out, err = f.runner.Handle(context.Background(), target, envelope.LaneExecutor)
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := f.open(t, out); res.Status != "cancelled" {
		t.Errorf("target: %s", res.Status)
	}
	if f.ran != 0 {
		t.Error("the target ran")
	}
	// The next attempt is another one.
	f.job.Attempt = 2
	if _, err := f.run(f.record(t, echo)); err != nil || f.ran != 1 {
		t.Errorf("attempt 2: ran=%d %v", f.ran, err)
	}
}
