package agent

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
)

func testSupervisor(run syncFunc) *supervisor {
	s := newSupervisor(run, joblog.New(os.Stderr, "", 0, &secret.Masker{}))
	s.minBackoff, s.maxBackoff, s.watchEvery = time.Millisecond, 4*time.Millisecond, 5*time.Millisecond
	return s
}

func TestPanicInSyncIsRecoveredAndRestarted(t *testing.T) {
	var runs atomic.Int32
	s := testSupervisor(func(ctx context.Context, beat func(time.Duration)) error {
		if runs.Add(1) <= 2 {
			panic("boom")
		}
		beat(time.Hour)
		<-ctx.Done()
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for runs.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if runs.Load() < 3 || s.Restarts() != 2 {
		t.Fatalf("runs %d restarts %d", runs.Load(), s.Restarts())
	}
	cancel()
	<-done
}

func TestStalledSyncIsCancelledAndRestarted(t *testing.T) {
	var runs atomic.Int32
	var cancelled atomic.Bool
	s := testSupervisor(func(ctx context.Context, beat func(time.Duration)) error {
		if runs.Add(1) == 1 {
			beat(10 * time.Millisecond) // then silent
			<-ctx.Done()
			cancelled.Store(true)
			return nil
		}
		beat(time.Hour)
		<-ctx.Done()
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for runs.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if runs.Load() < 2 || !cancelled.Load() || s.LastReason() == "" {
		t.Fatalf("runs %d cancelled %v reason %q", runs.Load(), cancelled.Load(), s.LastReason())
	}
	cancel()
	<-done
}

func TestSettingsErrorIsNotRestarted(t *testing.T) {
	var runs atomic.Int32
	s := testSupervisor(func(context.Context, func(time.Duration)) error {
		runs.Add(1)
		return errors.New("bad settings")
	})
	s.Run(context.Background())
	if runs.Load() != 1 || s.Restarts() != 0 {
		t.Fatalf("runs %d restarts %d", runs.Load(), s.Restarts())
	}
}
