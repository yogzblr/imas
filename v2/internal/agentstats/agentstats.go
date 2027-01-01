// Package agentstats keeps what the agent reports about itself: how long it
// has run, how often it was restarted, why it last ended, its memory and its
// handles. The restart count and the last exit are kept on disk, next to the
// lock file, so they survive the restart they describe.
package agentstats

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// Reasons an agent process can have ended.
const (
	Watchdog = "watchdog"
	Limit    = "limit"
	Update   = "update"
	Crash    = "crash"
	Stop     = "stop"
)

var reasons = map[string]bool{Watchdog: true, Limit: true, Update: true, Crash: true, Stop: true}

const (
	statsName = "agent-stats.json"
	noteName  = "exit-note"
)

type record struct {
	Restarts int    `json:"restarts"`
	Running  bool   `json:"running"`
	Reason   string `json:"reason,omitempty"`
}

// Tracker is the agent's self-report.
type Tracker struct {
	dir       string
	now       func() time.Time
	start     time.Time
	mu        sync.Mutex
	rec       record
	last      *string
	unapplied []string
}

// NotePath is the file in which the updater, or the service manager through
// "agent exit-note", says why the agent is being stopped. lockFile is the
// agent's lock file, which agent and updater share.
func NotePath(lockFile string) string { return filepath.Join(filepath.Dir(lockFile), noteName) }

// WriteNote records why the agent is about to be stopped. Only "update" and
// "limit" are taken; anything else is ignored, since a clean stop needs no
// note.
func WriteNote(lockFile, reason string) error {
	if reason != Update && reason != Limit {
		return nil
	}
	return os.WriteFile(NotePath(lockFile), []byte(reason), 0o600)
}

// Begin reads what the last run left, counts this start and marks the agent as
// running. A run that left no reason and was still marked running crashed.
func Begin(lockFile string, now func() time.Time) (*Tracker, error) {
	if now == nil {
		now = time.Now
	}
	t := &Tracker{dir: filepath.Dir(lockFile), now: now, start: now()}
	if err := os.MkdirAll(t.dir, 0o700); err != nil {
		return nil, err
	}
	var prev record
	data, err := os.ReadFile(filepath.Join(t.dir, statsName))
	first := errors.Is(err, os.ErrNotExist)
	if err != nil && !first {
		return nil, err
	}
	if !first {
		// A damaged file is taken as a crash with an unknown count.
		if json.Unmarshal(data, &prev) != nil {
			prev = record{Running: true}
		}
		reason := prev.Reason
		if reason == "" || !reasons[reason] {
			reason = Crash
			if !prev.Running {
				reason = Stop
			}
		}
		if note, err := os.ReadFile(filepath.Join(t.dir, noteName)); err == nil {
			// The watchdog's own reason stands; a note explains the rest.
			if n := string(note); (n == Update || n == Limit) && reason != Watchdog {
				reason = n
			}
		}
		t.last = &reason
		t.rec.Restarts = prev.Restarts + 1
	}
	_ = os.Remove(filepath.Join(t.dir, noteName))
	t.rec.Running = true
	return t, t.save()
}

func (t *Tracker) save() error {
	data, err := json.Marshal(t.rec)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(t.dir, ".stats-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(t.dir, statsName))
}

// End records why this run is ending. Call it once, just before exit.
func (t *Tracker) End(reason string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !reasons[reason] {
		reason = Stop
	}
	t.rec.Running, t.rec.Reason = false, reason
	return t.save()
}

// LimitsNotApplied records a limit that could not be set, by name, so that the
// report does not claim it.
func (t *Tracker) LimitsNotApplied(names ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, n := range names {
		found := false
		for _, u := range t.unapplied {
			found = found || u == n
		}
		if !found {
			t.unapplied = append(t.unapplied, n)
		}
	}
}

// Snapshot is the report to send now.
func (t *Tracker) Snapshot() settings.AgentStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	rss, handles := Process()
	return settings.AgentStats{
		UptimeS: int64(t.now().Sub(t.start).Seconds()), Restarts: t.rec.Restarts, LastExit: t.last,
		RSSBytes: rss, Handles: handles, LimitsNotApplied: append([]string(nil), t.unapplied...),
	}
}
