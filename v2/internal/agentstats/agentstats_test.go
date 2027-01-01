package agentstats

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func lockFile(t *testing.T) string { return filepath.Join(t.TempDir(), "agent.lock") }

func lastExit(t *testing.T, tr *Tracker) string {
	t.Helper()
	s := tr.Snapshot()
	if s.LastExit == nil {
		return "<null>"
	}
	return *s.LastExit
}

func TestFirstStartHasNullLastExitAndZeroRestarts(t *testing.T) {
	tr, err := Begin(lockFile(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := tr.Snapshot()
	if s.Restarts != 0 || s.LastExit != nil {
		t.Fatalf("%+v", s)
	}
	b, _ := json.Marshal(s)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"uptime_s", "restarts", "last_exit", "rss_bytes", "handles"} {
		if _, ok := m[k]; !ok {
			t.Errorf("%s is not sent: %s", k, b)
		}
	}
	if m["last_exit"] != nil {
		t.Errorf("last_exit %v, want null", m["last_exit"])
	}
}

func TestRestartsAndReasonsSurviveOnDisk(t *testing.T) {
	lf := lockFile(t)
	tr, _ := Begin(lf, nil)
	// No End: the process died.
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Crash || tr.Snapshot().Restarts != 1 {
		t.Fatalf("after a crash: %s %d", got, tr.Snapshot().Restarts)
	}
	_ = tr.End(Stop)
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Stop || tr.Snapshot().Restarts != 2 {
		t.Fatalf("after a stop: %s %d", got, tr.Snapshot().Restarts)
	}
	_ = tr.End(Watchdog)
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Watchdog || tr.Snapshot().Restarts != 3 {
		t.Fatalf("after the watchdog: %s", got)
	}
}

func TestNoteExplainsAStopAndIsUsedOnce(t *testing.T) {
	lf := lockFile(t)
	tr, _ := Begin(lf, nil)
	if err := WriteNote(lf, Update); err != nil {
		t.Fatal(err)
	}
	_ = tr.End(Stop) // SIGTERM from the updater's service stop
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Update {
		t.Fatalf("got %s", got)
	}
	if _, err := os.Stat(NotePath(lf)); !os.IsNotExist(err) {
		t.Fatal("the note was kept")
	}
	_ = tr.End(Stop)
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Stop {
		t.Fatalf("second: %s", got)
	}
	// A crash that the service manager says was the memory limit.
	if err := WriteNote(lf, Limit); err != nil {
		t.Fatal(err)
	}
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Limit {
		t.Fatalf("limit: %s", got)
	}
	// The watchdog's reason is never replaced by a note.
	_ = tr.End(Watchdog)
	_ = WriteNote(lf, Update)
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Watchdog {
		t.Fatalf("watchdog: %s", got)
	}
	// Other words are not written at all.
	if err := WriteNote(lf, "anything"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(NotePath(lf)); !os.IsNotExist(err) {
		t.Fatal("a note for an unknown reason was written")
	}
}

func TestDamagedFileCountsAsCrash(t *testing.T) {
	lf := lockFile(t)
	_, _ = Begin(lf, nil)
	if err := os.WriteFile(filepath.Join(filepath.Dir(lf), statsName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	tr, err := Begin(lf, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := lastExit(t, tr); got != Crash {
		t.Fatalf("got %s", got)
	}
}

func TestUptimeAndProcessNumbers(t *testing.T) {
	now := time.Unix(1000, 0)
	tr, _ := Begin(lockFile(t), func() time.Time { return now })
	now = now.Add(90 * time.Second)
	s := tr.Snapshot()
	if s.UptimeS != 90 {
		t.Fatalf("uptime %d", s.UptimeS)
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
		if s.RSSBytes <= 0 || s.Handles <= 0 {
			t.Fatalf("rss %d handles %d", s.RSSBytes, s.Handles)
		}
	}
	tr.LimitsNotApplied("job_memory", "job_memory", "job_tasks")
	if got := tr.Snapshot().LimitsNotApplied; len(got) != 2 {
		t.Fatalf("%v", got)
	}
}
