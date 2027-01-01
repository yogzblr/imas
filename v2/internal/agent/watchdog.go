package agent

import (
	"context"
	"errors"
	"time"

	"github.com/yogzblr/imas/v2/internal/lock"
	"github.com/yogzblr/imas/v2/internal/settings"
)

// ErrWatchdog is what Serve returns after the soft watchdog ended the agent. It
// is not nil, so that the service manager starts the agent again.
var ErrWatchdog = errors.New("agent restarted by the soft watchdog")

// watchdog is the soft limit: a sustained breach of a lower memory or handle
// threshold than the hard limit of the service manager. It waits until no job
// holds the shared lock, by taking the lock exclusively, so that no job is
// cut short, and then the agent exits and the service manager starts it again.
type watchdog struct {
	limits   settings.Limits
	lockFile string
	sample   func() (rss int64, handles int)
	every    time.Duration
	now      func() time.Time
	// onError is told when the lock could not be taken for a reason other
	// than the agent stopping. The watchdog then tries again at the next
	// tick, and tells again only when the error changes.
	onError func(error)
}

// Enabled is false when no threshold is set.
func (w *watchdog) Enabled() bool {
	return w.limits.WatchdogRSSBytes > 0 || w.limits.WatchdogHandles > 0
}

func (w *watchdog) sustain() time.Duration {
	if w.limits.WatchdogSustainSecs > 0 {
		return time.Duration(w.limits.WatchdogSustainSecs) * time.Second
	}
	return 5 * time.Minute
}

func (w *watchdog) breached() bool {
	rss, handles := w.sample()
	return (w.limits.WatchdogRSSBytes > 0 && rss > w.limits.WatchdogRSSBytes) ||
		(w.limits.WatchdogHandles > 0 && handles > w.limits.WatchdogHandles)
}

// Wait returns the exclusive lock once a breach has lasted for the sustain
// period and no job holds the lock. The caller holds it until the process
// exits. It returns nil when ctx ends first.
func (w *watchdog) Wait(ctx context.Context) *lock.Lock {
	every := w.every
	if every <= 0 {
		every = 10 * time.Second
	}
	now := w.now
	if now == nil {
		now = time.Now
	}
	t := time.NewTicker(every)
	defer t.Stop()
	var since time.Time
	var lastErr string
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if !w.breached() {
			since = time.Time{}
			continue
		}
		if since.IsZero() {
			since = now()
		}
		if now().Sub(since) < w.sustain() {
			continue
		}
		if w.lockFile == "" {
			return &lock.Lock{}
		}
		// Waits for running jobs and keeps new ones out.
		l, err := lock.Exclusive(ctx, w.lockFile)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if w.onError != nil && (lastErr == "" || lastErr != err.Error()) {
				w.onError(err)
			}
			lastErr = err.Error()
			continue
		}
		return l
	}
}
