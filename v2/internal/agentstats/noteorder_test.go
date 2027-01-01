package agentstats

import (
	"os"
	"testing"
	"time"
)

// The sequence on systemd 219: the updater writes "update" and stops the
// service; ExecStopPost runs exit-note, which has no verdict and writes
// "undetectable"; the next start must report "update", and still say that a
// limit kill cannot be told from a crash on this host.
func TestExitNoteWithoutVerdictDoesNotOverwriteTheUpdaterNote(t *testing.T) {
	lf := lockFile(t)
	tr, _ := Begin(lf, nil)
	if err := WriteNote(lf, Update); err != nil { // the updater
		t.Fatal(err)
	}
	_ = tr.End(Stop)                                    // SIGTERM from the service stop
	if err := WriteNote(lf, Undetectable); err != nil { // ExecStopPost on systemd 219
		t.Fatal(err)
	}
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Update {
		t.Fatalf("last_exit %s, want update", got)
	}
	if !hasProblem(tr, "limit_exit_undetectable") {
		t.Fatal("the missing verdict was lost")
	}
}

// The same when the stop had to kill the agent, so the run left no reason.
func TestUpdateNoteSurvivesExitNoteAfterAKill(t *testing.T) {
	lf := lockFile(t)
	_, _ = Begin(lf, nil)
	_ = WriteNote(lf, Update)
	_ = WriteNote(lf, Undetectable)
	tr, _ := Begin(lf, nil)
	if got := lastExit(t, tr); got != Update {
		t.Fatalf("got %s", got)
	}
}

func TestNotesNeverDowngrade(t *testing.T) {
	lf := lockFile(t)
	tr, _ := Begin(lf, nil)
	_ = WriteNote(lf, Update)
	_ = WriteNote(lf, Limit) // weaker than update
	_ = tr.End(Stop)
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Update {
		t.Fatalf("limit replaced update: %s", got)
	}

	// A stronger note replaces a weaker one and keeps the missing verdict.
	_ = WriteNote(lf, Undetectable)
	_ = WriteNote(lf, Limit)
	tr, _ = Begin(lf, nil)
	if got := lastExit(t, tr); got != Limit {
		t.Fatalf("got %s", got)
	}
	if !hasProblem(tr, "limit_exit_undetectable") {
		t.Fatal("verdict flag lost when a stronger note replaced the weaker")
	}
}

// A stale strong note does not protect itself: a fresh weaker one replaces it.
func TestStaleNoteIsReplaced(t *testing.T) {
	lf := lockFile(t)
	_, _ = Begin(lf, nil)
	_ = WriteNoteAt(lf, Update, time.Now().Add(-time.Hour))
	_ = WriteNote(lf, Undetectable)
	tr, _ := Begin(lf, nil)
	if got := lastExit(t, tr); got != Crash {
		t.Fatalf("got %s", got)
	}
	if !hasProblem(tr, "limit_exit_undetectable") {
		t.Fatal("not reported")
	}
	if _, err := os.Stat(NotePath(lf)); !os.IsNotExist(err) {
		t.Fatal("note kept")
	}
}
