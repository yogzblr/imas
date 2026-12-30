package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// SweepEvery is how often "agent serve" removes leftover job directories.
const SweepEvery = 5 * time.Minute

// dirs hands out per-job directories and removes strays.
type dirs struct {
	root   string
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
	release := func() {
		_ = removeAll(path)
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
	if err := os.Chmod(d.root, 0o711); err != nil {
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
		if !busy {
			errs = append(errs, removeAll(filepath.Join(d.root, e.Name())))
		}
	}
	return errors.Join(errs...)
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
