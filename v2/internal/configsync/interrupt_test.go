package configsync

import (
	"context"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/lock"
)

// A set that the agent was stopped before applying is fetched and applied by
// the next run.
func TestSetKeptWhenStoppedWaitingForLock(t *testing.T) {
	e := newEnv(t)
	e.srv.serve(e.set(1, nil, []Source{src("fluent-bit", "010-a.conf", "new\n", 1)}))
	update, err := lock.Exclusive(context.Background(), e.cfg.LockFile)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := e.syncer().once(ctx); err == nil { // stopped while waiting
		t.Fatal("applied while the update held the lock")
	}
	update.Unlock()
	s := e.syncer()
	if err := s.recoverAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.once(s); err != nil {
		t.Fatal(err)
	}
	if got := readDir(t, e.fb)["010-a.conf"]; got != "new\n" {
		t.Errorf("after the restart the directory holds %q", got)
	}
}
