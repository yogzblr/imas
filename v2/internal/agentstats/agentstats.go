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
	"strings"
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
	// NoLimitExit is set once the service manager has shown that it gives no
	// verdict on how a service ended (see Undetectable).
	NoLimitExit bool `json:"no_limit_exit,omitempty"`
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
	problems  []string
}

// Memory is a tracker that keeps nothing on disk, for an agent that cannot
// write its stats file. Its report says so (Problem).
func Memory(now func() time.Time) *Tracker {
	if now == nil {
		now = time.Now
	}
	return &Tracker{now: now, start: now(), rec: record{Running: true}}
}

// Problem records something that is wrong with the agent's own bookkeeping, by
// name, for the report.
func (t *Tracker) Problem(name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range t.problems {
		if p == name {
			return
		}
	}
	t.problems = append(t.problems, name)
}

// NotePath is the file in which the updater, or the service manager through
// "agent exit-note", says why the agent is being stopped. lockFile is the
// agent's lock file, which agent and updater share.
func NotePath(lockFile string) string { return filepath.Join(filepath.Dir(lockFile), noteName) }

// Undetectable is a note that says the service manager gave no verdict on how
// the service ended (systemd before 232 sets no $SERVICE_RESULT), so that a
// kill by the memory limit cannot be told from a crash on this host.
const Undetectable = "undetectable"

// NoteTTL is how long a note counts. A stop follows its note within seconds; a
// note older than this belongs to a stop that did not happen, and must not
// explain a later crash.
const NoteTTL = 10 * time.Minute

// note is the file's content. The boot id keeps a note that survived a reboot
// from explaining the first stop after it.
type note struct {
	Reason string `json:"reason"`
	At     int64  `json:"at"` // Unix seconds
	Boot   string `json:"boot"`
	// NoVerdict is set when the service manager gave no verdict on how the
	// service ended although a stronger note is kept (see WriteNoteAt).
	NoVerdict bool `json:"no_verdict,omitempty"`
}

// rank orders the notes: an update is known because the updater did it, a
// limit because systemd said so, and "undetectable" says only that nothing is
// known. A weaker note never replaces a stronger one.
func rank(reason string) int {
	switch reason {
	case Update:
		return 3
	case Limit:
		return 2
	case Undetectable:
		return 1
	}
	return 0
}

// parseNote returns the note in data if it is one this boot and recent.
func parseNote(data []byte, now time.Time) (note, bool) {
	var n note
	if json.Unmarshal(data, &n) != nil || n.Boot != bootID() || rank(n.Reason) == 0 {
		return n, false
	}
	age := now.Sub(time.Unix(n.At, 0))
	return n, age >= -time.Minute && age <= NoteTTL
}

// bootID identifies this boot of the machine; "" where it is not known.
var bootID = readBootID

// WriteNote records why the agent is about to be stopped. Only "update",
// "limit" and "undetectable" are taken; a clean stop needs no note.
func WriteNote(lockFile, reason string) error { return WriteNoteAt(lockFile, reason, time.Now()) }

// WriteNoteAt is WriteNote with the time to record. A fresh, valid note of
// the same boot is not replaced by a weaker one: the updater's "update" stays
// when systemd 219's exit-note, which has no verdict, runs after the stop. The
// missing verdict is then kept in the same note (NoVerdict) so that it is still
// reported.
func WriteNoteAt(lockFile, reason string, at time.Time) error {
	if rank(reason) == 0 {
		return nil
	}
	n := note{Reason: reason, At: at.Unix(), Boot: bootID()}
	if old, err := os.ReadFile(NotePath(lockFile)); err == nil {
		if prev, ok := parseNote(old, at); ok {
			if rank(prev.Reason) >= rank(reason) {
				n = prev
			} else {
				n.NoVerdict = prev.NoVerdict || prev.Reason == Undetectable
			}
			if reason == Undetectable {
				n.NoVerdict = true
			}
		}
	}
	data, err := json.Marshal(n)
	if err != nil {
		return err
	}
	return os.WriteFile(NotePath(lockFile), data, 0o600)
}

// RemoveNote deletes the note, for a stop that failed: nothing ended, so
// nothing is to be explained.
func RemoveNote(lockFile string) { _ = os.Remove(NotePath(lockFile)) }

// readNote returns the note's reason if it is one this boot and recent, and
// whether the service manager gave no verdict. The file is always removed: a
// note is used once.
func readNote(dir string, now time.Time) (reason string, noVerdict bool) {
	path := filepath.Join(dir, noteName)
	data, err := os.ReadFile(path)
	_ = os.Remove(path)
	if err != nil {
		return "", false
	}
	n, ok := parseNote(data, now)
	if !ok {
		return "", false
	}
	return n.Reason, n.NoVerdict || n.Reason == Undetectable
}

// DropStaleNote removes a note that is too old to be used. A running agent
// calls it now and then, so that a note left by a failed stop does not wait
// for a crash.
func (t *Tracker) DropStaleNote() {
	if t.dir == "" {
		return
	}
	data, err := os.ReadFile(filepath.Join(t.dir, noteName))
	if err != nil {
		return
	}
	var n note
	if json.Unmarshal(data, &n) != nil || t.now().Sub(time.Unix(n.At, 0)) > NoteTTL {
		_ = os.Remove(filepath.Join(t.dir, noteName))
	}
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
	n, noVerdict := readNote(t.dir, now())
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
		// A note explains only the endings it can: an update is a stop (or
		// a kill after the stop timed out), the limit is a crash. The
		// watchdog's own reason always stands.
		switch {
		case n == Update && (reason == Stop || reason == Crash):
			reason = Update
		case n == Limit && reason == Crash:
			reason = Limit
		}
		t.last = &reason
		t.rec.Restarts = prev.Restarts + 1
	}
	t.rec.NoLimitExit = prev.NoLimitExit || noVerdict
	t.rec.Running = true
	return t, t.save()
}

func (t *Tracker) save() error {
	if t.dir == "" {
		return nil // memory only
	}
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
	problems := append([]string(nil), t.problems...)
	if t.rec.NoLimitExit {
		// Said plainly: a kill by the memory limit shows as "crash" here.
		problems = append(problems, "limit_exit_undetectable")
	}
	return settings.AgentStats{
		UptimeS: int64(t.now().Sub(t.start).Seconds()), Restarts: t.rec.Restarts, LastExit: t.last,
		RSSBytes: rss, Handles: handles, LimitsNotApplied: append([]string(nil), t.unapplied...), Problems: problems,
	}
}

func readBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
