package lock

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func short(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	t.Cleanup(cancel)
	return ctx
}

func TestSharedAndExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.lock")
	a, err := Shared(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Shared(short(t), path)
	if err != nil {
		t.Fatalf("second shared holder: %v", err)
	}
	if _, err := Exclusive(short(t), path); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("exclusive while shared: %v", err)
	}
	a.Unlock()
	b.Unlock()
	x, err := Exclusive(short(t), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Shared(short(t), path); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shared while exclusive: %v", err)
	}
	x.Unlock()
	c, err := Shared(short(t), path)
	if err != nil {
		t.Fatal(err)
	}
	c.Unlock()
}

// A waiting exclusive holder goes before shared holders that come after it.
func TestWaitingExclusiveIsNotStarved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.lock")
	first, err := Shared(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		x, err := Exclusive(ctx, path)
		if err == nil {
			err = x.Unlock()
		}
		got <- err
	}()
	// Wait until the exclusive holder has taken the gate.
	for deadline := time.Now().Add(5 * time.Second); ; {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		l, err := Shared(ctx, path)
		cancel()
		if err != nil {
			break
		}
		l.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("new shared holders kept getting the lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	first.Unlock()
	if err := <-got; err != nil {
		t.Fatal(err)
	}
}
