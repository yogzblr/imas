package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/yogzblr/imas/v2/internal/actions"
)

// The sweep of one runner, as of another process on the same state directory,
// leaves the directory of a job that is running.
func TestSweepLeavesAnotherRunnersLiveJob(t *testing.T) {
	f := newFixture(t)
	other := NewRunner(f.c, nil, nil) // what "agent serve" holds beside "agent run"
	stray := ""
	f.executorF = func(_ context.Context, r actions.Request) (actions.Response, error) {
		stray = filepath.Join(filepath.Dir(r.Job.Dir), "stray-1")
		if err := os.Mkdir(stray, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := other.Sweep(); err != nil {
			t.Error(err)
		}
		if _, err := os.Stat(r.Job.Dir); err != nil {
			t.Errorf("the live job directory: %v", err)
		}
		if _, err := os.Stat(stray); err == nil {
			t.Error("a stray directory was left")
		}
		return actions.Response{}, nil
	}
	f.runner = NewRunner(f.c, f.executorF, nil)
	if _, err := f.run(f.record(t, echo)); err != nil {
		t.Fatal(err)
	}
	if stray == "" {
		t.Fatal("the job did not run")
	}
	if left, _ := os.ReadDir(filepath.Join(f.c.StateDir, "joblocks")); len(left) != 0 {
		t.Errorf("lock files left: %v", left)
	}
}
