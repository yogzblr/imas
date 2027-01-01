package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yogzblr/imas/v2/internal/agentstats"
	"github.com/yogzblr/imas/v2/internal/configsync"
	"github.com/yogzblr/imas/v2/internal/envelope"
	"github.com/yogzblr/imas/v2/internal/health"
	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/lock"
	"github.com/yogzblr/imas/v2/internal/version"
)

// maxRecord is the largest job or result record (BUILD.md, Contracts).
const maxRecord = 5_000_000

const (
	pollEvery   = 500 * time.Millisecond
	healthEvery = 10 * time.Second
)

// statsHook, if set, is given the tracker at start; tests use it to read the
// report.
var statsHook func(*agentstats.Tracker)

// watchEvery is how often the soft watchdog looks; tests shorten it.
var watchEvery = 10 * time.Second

// Serve picks up job files from the inbox and writes results to the outbox,
// until ctx ends. A file is "<name>.json"; a writer must create it under
// another name and rename it, because a file that ends in ".json" is taken as
// complete. The result has the same name in the outbox and is written
// atomically. One executor job and one control job run at a time, each on its
// own lane, so a cancel is handled while a job runs. The sync loop runs on its
// own goroutine, apart from both lanes, and a job never stops it.
func Serve(ctx context.Context, c Config, run Executor, log *joblog.Logger) error {
	parent := ctx
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	for _, d := range []string{c.Inbox, c.Outbox, c.StateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	lockFile := c.LockFile
	if lockFile == "" {
		lockFile = filepath.Join(c.StateDir, "agent.lock")
	}
	// What the agent reports about itself. If the file cannot be kept, the
	// agent logs it, carries on with a tracker that keeps nothing on disk and
	// says so in its report: restarts and last_exit are then not reliable.
	stats, err := agentstats.Begin(lockFile, nil)
	if err != nil {
		log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Failed, Err: fmt.Errorf("agent stats: %w", err)})
		stats = agentstats.Memory(nil)
		stats.Problem("stats_file")
	}
	if statsHook != nil {
		statsHook(stats)
	}
	limits := c.limits()
	unapplied = stats.LimitsNotApplied
	stats.LimitsNotApplied(applyServiceLimits(limits)...)
	r := NewRunner(c, run, nil)
	// Leftovers of a previous run: no job is running yet.
	if err := r.Sweep(); err != nil {
		log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Failed, Err: fmt.Errorf("sweep: %w", err)})
	}
	// Not fatal: the next tick writes it again, and an agent that exits here
	// is not restarted by the Windows service manager.
	if err := writeHealth(c); err != nil {
		log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Failed, Err: fmt.Errorf("health file: %w", err)})
	}

	var wg sync.WaitGroup
	if cs, ok := c.ConfigSync(); ok {
		cs.Stats = stats.Snapshot
		sup := newSupervisor(func(ctx context.Context, beat func(time.Duration)) error {
			return configsync.RunWatched(ctx, cs, beat)
		}, log)
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A sync loop that panics or stops is started again; one that
			// cannot run is reported. Jobs carry on either way.
			sup.Run(ctx)
		}()
	}
	// The soft watchdog ends the agent, between jobs, on a sustained breach.
	var watchdogLock *lock.Lock
	wd := &watchdog{limits: limits, lockFile: lockFile, sample: agentstats.Process, every: watchEvery,
		onError: func(err error) {
			// The agent is over its threshold and cannot be restarted between
			// jobs: that is said in the log and in the report.
			log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Failed, Err: fmt.Errorf("watchdog: cannot take the agent lock to restart: %w", err)})
			stats.Problem("watchdog_lock_failed")
		}}
	if wd.Enabled() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l := wd.Wait(ctx); l != nil {
				watchdogLock = l
				_ = stats.End(agentstats.Watchdog)
				log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Failed, Err: errors.New("watchdog: memory or handles stayed over the threshold; restarting between jobs")})
				cancel()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		housekeeping(ctx, c, r, log, stats)
	}()

	lanes := map[string]chan string{envelope.LaneExecutor: make(chan string), envelope.LaneControl: make(chan string)}
	var inflight sync.Map // file names being handled
	for lane, ch := range lanes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range ch {
				handleFile(ctx, c, r, lane, name, log)
				inflight.Delete(name)
			}
		}()
	}
	t := time.NewTicker(pollEvery)
	defer t.Stop()
	for {
		scan(c, lanes, &inflight, ctx, log)
		select {
		case <-ctx.Done():
			for _, ch := range lanes {
				close(ch)
			}
			wg.Wait()
			if watchdogLock != nil {
				// Held until now, so that no job started after the decision.
				_ = watchdogLock.Unlock()
				return ErrWatchdog
			}
			_ = stats.End(agentstats.Stop)
			return nil
		case <-t.C:
		}
	}
}

// scan offers each new file in the inbox to its lane. A lane that is busy
// leaves the file for the next scan.
func scan(c Config, lanes map[string]chan string, inflight *sync.Map, ctx context.Context, log *joblog.Logger) {
	entries, err := os.ReadDir(c.Inbox)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") || !e.Type().IsRegular() {
			continue
		}
		if _, busy := inflight.Load(name); busy {
			continue
		}
		record, err := readRecord(filepath.Join(c.Inbox, name))
		if err != nil {
			log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Refused, Err: err})
			_ = os.Remove(filepath.Join(c.Inbox, name))
			continue
		}
		// Only for routing: Handle verifies the signed lane and refuses a
		// record that arrived on the wrong one.
		var peek struct {
			Lane string `json:"lane"`
		}
		_ = json.Unmarshal(record, &peek)
		ch, ok := lanes[peek.Lane]
		if !ok {
			log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Refused, Err: errors.New("unknown lane")})
			_ = os.Remove(filepath.Join(c.Inbox, name))
			continue
		}
		inflight.Store(name, true)
		select {
		case ch <- name:
		default:
			inflight.Delete(name)
		}
	}
}

func readRecord(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if err == nil && len(b) > maxRecord {
		err = errors.New("job record is over 5,000,000 bytes")
	}
	return b, err
}

// handleFile runs one inbox file. The file is removed once its result is in
// the outbox or the job was refused: a refused job produces no result.
func handleFile(ctx context.Context, c Config, r *Runner, lane, name string, log *joblog.Logger) {
	path := filepath.Join(c.Inbox, name)
	record, err := readRecord(path)
	if err != nil {
		log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Refused, Err: err})
		_ = os.Remove(path)
		return
	}
	start := time.Now()
	// When the agent stops, a running job is cancelled and still answered.
	res, err := r.Handle(ctx, record, lane)
	if err != nil {
		phase := joblog.Failed
		if strings.HasPrefix(err.Error(), "refused") {
			phase = joblog.Refused
		}
		log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: phase, Err: err})
		_ = os.Remove(path)
		return
	}
	if err := writeAtomic(filepath.Join(c.Outbox, name), res); err != nil {
		// The job ran and its result is lost; leave the file where it is so
		// that the claim record refuses a second run, and say so.
		log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Failed, Err: fmt.Errorf("result: %w", err)})
		return
	}
	log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Completed, Duration: time.Since(start)})
	_ = os.Remove(path)
}

func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".result-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op once renamed
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func writeHealth(c Config) error {
	return health.Write(c.HealthFile, health.Record{Version: version.Version, PID: os.Getpid(), Time: time.Now().UTC()})
}

// housekeeping writes the health record and sweeps job directories.
func housekeeping(ctx context.Context, c Config, r *Runner, log *joblog.Logger, stats *agentstats.Tracker) {
	h, s := time.NewTicker(healthEvery), time.NewTicker(SweepEvery)
	defer h.Stop()
	defer s.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.C:
			stats.DropStaleNote()
			if err := writeHealth(c); err != nil {
				log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Failed, Err: err})
			}
		case <-s.C:
			if err := r.Sweep(); err != nil {
				log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Failed, Err: fmt.Errorf("sweep: %w", err)})
			}
		}
	}
}
