package agent

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/lock"
	"github.com/yogzblr/imas/v2/internal/settings"
)

func TestWatchdogNeedsASustainedBreach(t *testing.T) {
	var rss atomic.Int64
	var clock atomic.Int64 // seconds
	w := &watchdog{
		limits: settings.Limits{WatchdogRSSBytes: 100, WatchdogSustainSecs: 60},
		sample: func() (int64, int) { return rss.Load(), 0 },
		every:  time.Millisecond,
		now:    func() time.Time { return time.Unix(clock.Load(), 0) },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got := make(chan *lock.Lock, 1)
	go func() { got <- w.Wait(ctx) }()

	// A short spike does not count.
	rss.Store(500)
	time.Sleep(20 * time.Millisecond)
	rss.Store(10)
	clock.Add(30)
	time.Sleep(20 * time.Millisecond)
	select {
	case <-got:
		t.Fatal("fired on a spike")
	default:
	}
	rss.Store(500)
	time.Sleep(20 * time.Millisecond)
	clock.Add(61)
	select {
	case l := <-got:
		if l == nil {
			t.Fatal("nil lock")
		}
	case <-time.After(time.Second):
		t.Fatal("did not fire on a sustained breach")
	}
}

func TestWatchdogWaitsForRunningJobs(t *testing.T) {
	lf := filepath.Join(t.TempDir(), "agent.lock")
	job, err := lock.Shared(context.Background(), lf) // a running job
	if err != nil {
		t.Fatal(err)
	}
	w := &watchdog{
		limits:   settings.Limits{WatchdogHandles: 1, WatchdogSustainSecs: 1},
		lockFile: lf,
		sample:   func() (int64, int) { return 0, 1000 },
		every:    time.Millisecond,
		now:      time.Now,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got := make(chan *lock.Lock, 1)
	go func() { got <- w.Wait(ctx) }()
	select {
	case <-got:
		t.Fatal("took the lock while a job held it")
	case <-time.After(1500 * time.Millisecond):
	}
	// While it waits, no new job may start.
	short, stop := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer stop()
	if l, err := lock.Shared(short, lf); err == nil {
		l.Unlock()
		t.Fatal("a new job got in while the watchdog waited")
	}
	job.Unlock()
	select {
	case l := <-got:
		if l == nil {
			t.Fatal("nil")
		}
		l.Unlock()
	case <-time.After(5 * time.Second):
		t.Fatal("did not run after the job ended")
	}
}

func TestWatchdogOffWithoutThresholds(t *testing.T) {
	if (&watchdog{}).Enabled() {
		t.Fatal("enabled")
	}
}
