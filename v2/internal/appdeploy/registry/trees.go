package registry

import (
	"fmt"
	"path/filepath"
	"sync"

	"github.com/yogzblr/imas/v2/internal/appdeploy/safearc"
)

// Trees are the directories a job filled from an archive or a repository, whose
// links are someone else's. A later step that writes by a path into one of them
// must really stay inside it. The methods are safe for concurrent use and do
// nothing on a nil *Trees.
type Trees struct {
	mu    sync.Mutex
	roots []string
}

// Add records dir, a clean absolute path.
func (t *Trees) Add(dir string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.roots = append(t.roots, dir)
}

// Check refuses a clean absolute path that names something in a recorded tree
// but, followed on disk as it is now, leads out of it.
func (t *Trees) Check(path string) error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, root := range t.roots {
		realRoot, err := safearc.Resolve(root)
		if err != nil {
			return fmt.Errorf("cannot resolve %s: %w", root, err)
		}
		if !safearc.Within(root, path) && !safearc.Within(realRoot, path) {
			continue
		}
		real, err := safearc.Resolve(path)
		if err != nil {
			return fmt.Errorf("cannot resolve %s: %w", path, err)
		}
		if !safearc.Within(realRoot, real) {
			return fmt.Errorf("%s leads out of %s through a link", filepath.ToSlash(path), filepath.ToSlash(root))
		}
	}
	return nil
}
