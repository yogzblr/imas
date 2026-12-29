// Package lock is a shared/exclusive file lock between processes. Jobs and the
// sync loop hold it shared; the updater holds it exclusively.
//
// Two files are used: path, which carries the lock, and path+".gate", which a
// waiting exclusive holder keeps so that new shared holders queue behind it.
// For that reason a process must not take the lock shared while it already
// holds it.
package lock

import (
	"context"
	"errors"
	"os"
	"time"
)

const pollEvery = 25 * time.Millisecond

// errBusy is what tryLock returns when someone else holds the file.
var errBusy = errors.New("lock is held")

// Lock is a held lock.
type Lock struct{ files []*os.File }

// Shared waits until no one holds, or is waiting for, the exclusive lock.
func Shared(ctx context.Context, path string) (*Lock, error) {
	gate, err := acquire(ctx, path+".gate", false)
	if err != nil {
		return nil, err
	}
	defer gate.Close()
	f, err := acquire(ctx, path, false)
	if err != nil {
		return nil, err
	}
	return &Lock{files: []*os.File{f}}, nil
}

// Exclusive waits until every holder has released the lock.
func Exclusive(ctx context.Context, path string) (*Lock, error) {
	gate, err := acquire(ctx, path+".gate", true)
	if err != nil {
		return nil, err
	}
	f, err := acquire(ctx, path, true)
	if err != nil {
		gate.Close()
		return nil, err
	}
	return &Lock{files: []*os.File{f, gate}}, nil
}

// Unlock releases the lock. Closing the file releases the operating system
// lock, so it is also released if the process dies.
func (l *Lock) Unlock() error {
	var errs []error
	for _, f := range l.files {
		errs = append(errs, f.Close())
	}
	l.files = nil
	return errors.Join(errs...)
}

func acquire(ctx context.Context, path string, exclusive bool) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	t := time.NewTicker(pollEvery)
	defer t.Stop()
	for {
		err := tryLock(f, exclusive)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, errBusy) {
			f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}
