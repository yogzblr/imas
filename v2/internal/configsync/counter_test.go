package configsync

import (
	"context"
	"testing"
)

// The counter of a manifest that changes no file is remembered, so an older
// one is refused afterwards.
func TestCounterRememberedWhenFilesUnchanged(t *testing.T) {
	e := newEnv(t)
	a := []Source{src("fluent-bit", "010-a.conf", "good\n", 1)}
	b := append([]Source{src("fluent-bit", "020-withdrawn.conf", "withdrawn\n", 1)}, a...)
	r1, r2, r3 := e.set(1, nil, a), e.set(2, nil, b), e.set(3, nil, a)
	s := e.syncer()
	e.srv.serve(r1)
	if _, err := e.once(s); err != nil {
		t.Fatal(err)
	}
	if _, err := s.handle(context.Background(), r3); err != nil {
		t.Fatal(err)
	}
	// From disk, as the next run would.
	s = e.syncer()
	if _, err := s.handle(context.Background(), r2); err != nil {
		t.Fatal(err)
	}
	if s.rejection == "" {
		t.Error("a replay of an older manifest was accepted")
	}
	if _, ok := readDir(t, e.fb)["020-withdrawn.conf"]; ok {
		t.Error("the withdrawn file is back")
	}
}
