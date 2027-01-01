package agentstats

import (
	"os"
	"strings"
	"testing"
	"time"
)

func hasProblem(tr *Tracker, name string) bool {
	for _, p := range tr.Snapshot().Problems {
		if p == name {
			return true
		}
	}
	return false
}

// The updater wrote "update", the stop failed, the agent went on running and
// crashed later. The crash must not be called an update.
func TestStaleNoteDoesNotRelabelALaterCrash(t *testing.T) {
	lf := lockFile(t)
	_, _ = Begin(lf, nil)
	if err := WriteNoteAt(lf, Update, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	tr, _ := Begin(lf, nil) // the previous run never ended: a crash
	if got := lastExit(t, tr); got != Crash {
		t.Fatalf("got %s", got)
	}
	if _, err := os.Stat(NotePath(lf)); !os.IsNotExist(err) {
		t.Fatal("the stale note was kept")
	}
}

func TestFailedStopRemovesTheNote(t *testing.T) {
	lf := lockFile(t)
	_, _ = Begin(lf, nil)
	_ = WriteNote(lf, Update)
	RemoveNote(lf) // what the updater does when the stop fails
	tr, _ := Begin(lf, nil)
	if got := lastExit(t, tr); got != Crash {
		t.Fatalf("got %s", got)
	}
}

func TestNoteFromAnotherBootOrDamagedIsIgnored(t *testing.T) {
	lf := lockFile(t)
	tr, _ := Begin(lf, nil)
	old := bootID
	defer func() { bootID = old }()
	bootID = func() string { return "boot-A" }
	_ = WriteNote(lf, Update)
	bootID = func() string { return "boot-B" }
	_ = tr.End(Stop)
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Stop {
		t.Fatalf("another boot: %s", got)
	}
	for _, junk := range []string{"update", "{", `{"reason":"update","at":0,"boot":"boot-B"}`,
		`{"reason":"rm -rf","at":` + "9999999999" + `,"boot":"boot-B"}`} {
		_ = tr.End(Stop)
		if err := os.WriteFile(NotePath(lf), []byte(junk), 0o600); err != nil {
			t.Fatal(err)
		}
		tr, _ = Begin(lf, nil)
		if got := lastExit(t, tr); got != Stop {
			t.Errorf("%q gave %s", junk, got)
		}
	}
}

// A note explains only the endings it can.
func TestNoteOnlyExplainsEndingsItCan(t *testing.T) {
	lf := lockFile(t)
	tr, _ := Begin(lf, nil)
	_ = tr.End(Stop)
	_ = WriteNote(lf, Limit) // a clean stop is not a limit kill
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Stop {
		t.Fatalf("limit on a stop: %s", got)
	}
	_ = tr.End(Watchdog)
	_ = WriteNote(lf, Limit)
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Watchdog {
		t.Fatalf("limit on a watchdog exit: %s", got)
	}
}

// Where systemd gives no verdict, the report says that limit cannot be told
// from crash, and the kill still shows as crash.
func TestUndetectableLimitIsSaidNotGuessed(t *testing.T) {
	lf := lockFile(t)
	tr, _ := Begin(lf, nil)
	if hasProblem(tr, "limit_exit_undetectable") {
		t.Fatal("claimed before it was known")
	}
	_ = WriteNote(lf, Undetectable)
	tr, _ = Begin(lf, nil) // the run ended without a reason: a crash
	if got := lastExit(t, tr); got != Crash {
		t.Fatalf("got %s", got)
	}
	if !hasProblem(tr, "limit_exit_undetectable") {
		t.Fatal("not reported")
	}
	// It stays reported on later starts.
	_ = tr.End(Stop)
	tr, _ = Begin(lf, nil)
	if !hasProblem(tr, "limit_exit_undetectable") {
		t.Fatal("forgotten")
	}
}

func TestRunningAgentDropsAStaleNoteOnly(t *testing.T) {
	lf := lockFile(t)
	tr, _ := Begin(lf, nil)
	_ = WriteNote(lf, Update)
	tr.DropStaleNote()
	if _, err := os.Stat(NotePath(lf)); err != nil {
		t.Fatal("a fresh note was dropped")
	}
	_ = WriteNoteAt(lf, Update, time.Now().Add(-NoteTTL-time.Minute))
	tr.DropStaleNote()
	if _, err := os.Stat(NotePath(lf)); !os.IsNotExist(err) {
		t.Fatal("a stale note was kept")
	}
	if strings.Contains(NotePath(lf), "..") {
		t.Fatal(NotePath(lf))
	}
}
