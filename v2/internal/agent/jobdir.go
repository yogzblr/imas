package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/yogzblr/imas/v2/internal/lock"
)

// SweepEvery is how often "agent serve" removes leftover job directories.
const SweepEvery = 5 * time.Minute

// dirs hands out per-job directories and removes strays.
type dirs struct {
	root string
	// locks holds one lock file per job directory, held while the job runs, so
	// that another process's sweep leaves the directory alone.
	locks  string
	mu     sync.Mutex
	active map[string]bool
}

func newDirs(root string) *dirs { return &dirs{root: root, active: map[string]bool{}} }

// create makes the job's own directory, 0700. The returned function removes it
// and must run on every way out.
func (d *dirs) create(jobID string, attempt int) (string, func(), error) {
	name := fmt.Sprintf("%s-%d", jobID, attempt)
	path := filepath.Join(d.root, name)
	d.mu.Lock()
	d.active[name] = true // before it exists, so a sweep never takes it
	d.mu.Unlock()
	var held *lock.Lock
	release := func() {
		_ = removeAll(path)
		d.unlock(name, held)
		d.mu.Lock()
		delete(d.active, name)
		d.mu.Unlock()
	}
	// The root can be entered but not listed by others, so that a job that
	// runs as another user can reach its own directory (0700, below).
	if err := os.MkdirAll(d.root, 0o711); err != nil {
		release()
		return "", nil, err
	}
	if err := checkRoot(d.root); err != nil {
		release()
		return "", nil, err
	}
	if err := os.Chmod(d.root, 0o711); err != nil {
		release()
		return "", nil, err
	}
	if err := restrictRoot(d.root); err != nil {
		release()
		return "", nil, fmt.Errorf("jobs root: %w", err)
	}
	var err error
	if held, err = d.lock(context.Background(), name); err != nil {
		release()
		return "", nil, err
	}
	_ = removeAll(path) // left by a crash of an earlier run
	if err := os.Mkdir(path, 0o700); err != nil {
		release()
		return "", nil, err
	}
	return path, release, nil
}

// sweep removes everything in the root that no running job owns. Links are
// removed, never followed.
func (d *dirs) sweep() error {
	if err := checkRoot(d.root); err != nil {
		return err
	}
	entries, err := os.ReadDir(d.root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		d.mu.Lock()
		busy := d.active[e.Name()]
		d.mu.Unlock()
		if busy {
			continue
		}
		// A cancelled context makes this a single try.
		once, cancel := context.WithCancel(context.Background())
		cancel()
		held, err := d.lock(once, e.Name())
		if errors.Is(err, context.Canceled) {
			continue // another process is running this job
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, removeAll(filepath.Join(d.root, e.Name())))
		d.unlock(e.Name(), held)
	}
	return errors.Join(errs...)
}

// checkRoot refuses a jobs root that is a link: the sweep and the job
// directories must stay inside a directory that is ours.
func checkRoot(root string) error {
	fi, err := os.Lstat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("the jobs root %s is not a plain directory", root)
	}
	return nil
}

// removeAll removes a tree without following links. A job may have made
// directories it cannot enter, and on Windows a file is briefly held after its
// process ends, so it opens permissions and retries.
func removeAll(path string) error {
	var err error
	for i := 0; i < 20; i++ {
		if err = os.RemoveAll(path); err == nil {
			return nil
		}
		if runtime.GOOS != "windows" {
			// Directories only; WalkDir does not follow links.
			_ = filepath.WalkDir(path, func(p string, e fs.DirEntry, werr error) error {
				if e != nil && e.IsDir() {
					_ = os.Chmod(p, 0o700)
				}
				return nil
			})
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}

func (d *dirs) lock(ctx context.Context, name string) (*lock.Lock, error) {
	if d.locks == "" {
		return nil, nil
	}
	if err := os.MkdirAll(d.locks, 0o700); err != nil {
		return nil, err
	}
	return lock.Exclusive(ctx, filepath.Join(d.locks, name))
}

// unlock releases a job's lock and removes its files.
func (d *dirs) unlock(name string, l *lock.Lock) {
	if l == nil {
		return
	}
	_ = l.Unlock()
	_ = os.Remove(filepath.Join(d.locks, name))
	_ = os.Remove(filepath.Join(d.locks, name+".gate"))
}
