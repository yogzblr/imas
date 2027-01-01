package configsync

import (
	"context"
	"testing"
	"time"
)

// A set that failed is not tried again when the server sends it again, also
// after a restart, until another hash arrives.
func TestFailedSetIsNotRetriedUntilTheHashChanges(t *testing.T) {
	e := newEnv(t)
	bad := e.set(1, nil, []Source{src("fluent-bit", "010-a.conf", "FAILRELOAD\n", 1)})
	s := e.syncer()
	if applied, err := s.handle(context.Background(), bad); err != nil || !applied {
		t.Fatalf("first: %v %v", applied, err)
	}
	if s.st.State != StateFailed {
		t.Fatalf("state %s", s.st.State)
	}
	n := reloads(t, e.fb)
	if n == 0 {
		t.Fatal("the reload never ran")
	}
	for range 2 {
		if applied, err := s.handle(context.Background(), bad); err != nil || applied {
			t.Fatalf("again: %v %v", applied, err)
		}
	}
	// A restart reads the state and does not retry either.
	s2 := e.syncer()
	if applied, err := s2.handle(context.Background(), bad); err != nil || applied {
		t.Fatalf("after restart: %v %v", applied, err)
	}
	if got := reloads(t, e.fb); got != n {
		t.Fatalf("reloads %d, want %d", got, n)
	}
	// Another hash is tried, and success clears the mark.
	good := e.set(2, nil, []Source{src("fluent-bit", "010-a.conf", "fine\n", 2)})
	if applied, err := s2.handle(context.Background(), good); err != nil || !applied {
		t.Fatalf("good: %v %v", applied, err)
	}
	if s2.st.State != StateApplied || s2.st.FailedHash != "" {
		t.Fatalf("state %s failed %q", s2.st.State, s2.st.FailedHash)
	}
}

func TestBeatReportsEveryWait(t *testing.T) {
	e := newEnv(t)
	s := e.syncer()
	var quiet []time.Duration
	s.beat = func(d time.Duration) { quiet = append(quiet, d) }
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = s.loop(ctx)
	if len(quiet) == 0 {
		t.Fatal("no beat")
	}
}
