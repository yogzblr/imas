package agent

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/yogzblr/imas/v2/internal/joblog"
)

// syncFunc is the sync loop. It calls beat with the longest time it may then
// stay silent.
type syncFunc func(ctx context.Context, beat func(maxQuiet time.Duration)) error

// supervisor keeps the sync loop running. A panic in it is recovered and the
// loop started again after a back-off; a loop that is silent for longer than
// it said it would be is cancelled and started again. Jobs run on other
// goroutines and are never touched: a panic here cannot stop them.
type supervisor struct {
	run         syncFunc
	log         *joblog.Logger
	minBackoff  time.Duration
	maxBackoff  time.Duration
	stableAfter time.Duration // a run this long resets the back-off
	watchEvery  time.Duration
	restarts    atomic.Int64
	lastReason  atomic.Value // string
	sleep       func(ctx context.Context, d time.Duration)
	now         func() time.Time
}

func newSupervisor(run syncFunc, log *joblog.Logger) *supervisor {
	return &supervisor{
		run: run, log: log, minBackoff: time.Second, maxBackoff: 5 * time.Minute,
		stableAfter: 10 * time.Minute, watchEvery: 5 * time.Second, now: time.Now,
		sleep: func(ctx context.Context, d time.Duration) {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
			case <-t.C:
			}
		},
	}
}

// Restarts is how many times the loop was started again.
func (s *supervisor) Restarts() int64 { return s.restarts.Load() }

// LastReason is why the loop was last started again, or "".
func (s *supervisor) LastReason() string {
	v, _ := s.lastReason.Load().(string)
	return v
}

type outcome struct {
	err      error
	panicked bool
}

// Run blocks until ctx ends or the loop returns an error that a restart
// cannot fix (its settings cannot be used).
func (s *supervisor) Run(ctx context.Context) {
	backoff := s.minBackoff
	for ctx.Err() == nil {
		started := s.now()
		out, reason := s.once(ctx)
		if ctx.Err() != nil {
			return
		}
		if reason == "" {
			// It returned on its own: with an error, its settings are
			// unusable and a restart would fail the same way.
			if out.err != nil {
				s.log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Failed, Uses: "configsync", Err: out.err})
			}
			return
		}
		s.log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Failed, Uses: "configsync", Err: errors.New(reason + "; restarting")})
		s.lastReason.Store(reason)
		s.restarts.Add(1)
		if s.now().Sub(started) >= s.stableAfter {
			backoff = s.minBackoff
		}
		s.sleep(ctx, backoff)
		backoff = min(backoff*2, s.maxBackoff)
	}
}

// once runs the loop once. reason is empty when the loop returned normally.
func (s *supervisor) once(ctx context.Context) (out outcome, reason string) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var deadline atomic.Int64
	beat := func(maxQuiet time.Duration) { deadline.Store(s.now().Add(maxQuiet).UnixNano()) }
	beat(time.Minute) // until the loop says more
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- outcome{err: fmt.Errorf("panic: %v", r), panicked: true}
			}
		}()
		done <- outcome{err: s.run(runCtx, beat)}
	}()
	t := time.NewTicker(s.watchEvery)
	defer t.Stop()
	for {
		select {
		case o := <-done:
			if o.panicked {
				return o, "the sync loop panicked: " + o.err.Error()
			}
			return o, ""
		case <-ctx.Done():
			return outcome{}, ""
		case <-t.C:
			if s.now().UnixNano() > deadline.Load() {
				// Cancelled, not waited for: a stuck goroutine may never
				// return, and a new loop does not need it to.
				cancel()
				return outcome{}, "the sync loop made no progress"
			}
		}
	}
}
