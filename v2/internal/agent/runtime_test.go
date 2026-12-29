//go:build !windows

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/envelope"
)

func TestChildEnvIsMinimal(t *testing.T) {
	t.Setenv("IMAS_TEST_TOKEN", "hunter2")
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid")
	env := ChildEnv("/jobs/x", nil)
	got := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = v
	}
	for k := range got {
		switch k {
		case "PATH", "LANG", "HOME", "TMPDIR", "TMP", "TEMP":
		default:
			t.Errorf("unexpected variable %s", k)
		}
	}
	if got["TMPDIR"] != "/jobs/x" || got["TMP"] != "/jobs/x" || got["TEMP"] != "/jobs/x" || got["HOME"] != "/jobs/x" {
		t.Fatalf("%v", got)
	}
	sw := &userSwitch{name: "svc", home: "/home/svc"}
	got = map[string]string{}
	for _, kv := range ChildEnv("/jobs/x", sw) {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = v
	}
	if got["HOME"] != "/home/svc" || got["USER"] != "svc" || got["LOGNAME"] != "svc" || got["TMPDIR"] != "/jobs/x" {
		t.Fatalf("%v", got)
	}
}

func TestJobDirectoryExistsDuringAndIsGoneAfter(t *testing.T) {
	f := newFixture(t)
	var seen string
	f.executorF = func(ctx context.Context, r actions.Request) (actions.Response, error) {
		seen = r.Job.Dir
		if info, err := os.Stat(seen); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("job dir: %v %v", info, err)
		}
		_ = os.WriteFile(filepath.Join(seen, "x"), []byte("x"), 0o600)
		// A directory the job made unreadable must not stop the removal.
		_ = os.MkdirAll(filepath.Join(seen, "locked", "sub"), 0o700)
		_ = os.Chmod(filepath.Join(seen, "locked"), 0)
		return actions.Response{}, nil
	}
	out, err := f.run(f.record(t, echo))
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := f.open(t, out); r.Status != "succeeded" {
		t.Fatal(r.Status)
	}
	if seen == "" || !strings.HasPrefix(seen, filepath.Join(f.c.StateDir, "jobs")) {
		t.Fatalf("dir %q", seen)
	}
	if _, err := os.Stat(seen); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("job dir left behind: %v", err)
	}
}

func TestJobDirectoryRemovedOnTimeoutAndError(t *testing.T) {
	for name, exec := range map[string]Executor{
		"timeout": func(ctx context.Context, r actions.Request) (actions.Response, error) {
			<-ctx.Done()
			return actions.Response{Stdout: "so far"}, nil
		},
		"error": func(ctx context.Context, r actions.Request) (actions.Response, error) {
			return actions.Response{}, errors.New("boom")
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.job.Limits.TimeoutSeconds = 1
			var dir string
			f.executorF = func(ctx context.Context, r actions.Request) (actions.Response, error) {
				dir = r.Job.Dir
				return exec(ctx, r)
			}
			out, err := f.run(f.record(t, echo))
			if err != nil {
				t.Fatal(err)
			}
			r, resp := f.open(t, out)
			if name == "timeout" && (r.Status != "timed_out" || resp.Stdout != "so far") {
				t.Fatalf("%s %q", r.Status, resp.Stdout)
			}
			if name == "error" && r.Status != "failed" {
				t.Fatal(r.Status)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("job dir left behind: %v", err)
			}
		})
	}
}

func TestSweepKeepsRunningJobsAndDoesNotFollowLinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := newDirs(root)
	live, release, err := d.create("j-live1234", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// Leftovers: a directory with a link out of it, a link to a directory, a file.
	stale := filepath.Join(root, "j-stale123-1")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(stale, "out")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.sweep(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Fatal("a running job's directory was swept")
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 {
		t.Fatalf("left: %v", entries)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("sweep followed a link out of the job directory")
	}
}

// blocking is an executor that runs until it is stopped.
func blocking(started chan<- string) Executor {
	return func(ctx context.Context, r actions.Request) (actions.Response, error) {
		started <- r.Job.Dir
		<-ctx.Done()
		return actions.Response{Stdout: "output so far"}, nil
	}
}

func (f *fixture) cancelJob(t *testing.T, targetID string, attempt int, id string) (envelope.Result, actions.Response) {
	t.Helper()
	f.job.JobID, f.job.Lane, f.job.Type = id, "control", "cancel"
	f.job.Target = &envelope.Target{JobID: targetID, Attempt: attempt}
	out, err := Run0(f, []byte(`{}`), t)
	if err != nil {
		t.Fatal(err)
	}
	return f.open(t, out)
}

// Run0 handles a record through the shared runner.
func Run0(f *fixture, payload []byte, t *testing.T) ([]byte, error) {
	return f.runner.Handle(context.Background(), f.record(t, string(payload)), "")
}

func TestCancelStopsTheRunningJob(t *testing.T) {
	f := newFixture(t)
	started := make(chan string, 1)
	f.runner = NewRunner(f.c, blocking(started), nil)
	f.job.Limits.TimeoutSeconds = 60
	target := f.job.JobID

	type outcome struct {
		out []byte
		err error
	}
	done := make(chan outcome, 1)
	rec := f.record(t, echo)
	go func() {
		out, err := f.runner.Handle(context.Background(), rec, envelope.LaneExecutor)
		done <- outcome{out, err}
	}()
	dir := <-started

	// A cancel for another job, and one for another attempt, change nothing.
	for _, c := range []struct {
		id      string
		attempt int
	}{{"j-other12345678", 1}, {target, 2}} {
		r, _ := f.cancelJob(t, c.id, c.attempt, "j-cancel"+strings.Repeat("x", 6)+string(rune('a'+c.attempt)))
		if r.Status != "failed" || r.Reason == nil || *r.Reason != "not_running" {
			t.Fatalf("wrong target: %+v", r)
		}
		select {
		case <-done:
			t.Fatal("the job was stopped by a cancel for another target")
		default:
		}
	}

	r, _ := f.cancelJob(t, target, 1, "j-cancelmatch1234")
	if r.Status != "succeeded" || r.Type != "cancel" {
		t.Fatalf("cancel: %+v", r)
	}
	// The cancel is answered only after the target ended and its directory went.
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("job dir left behind: %v", err)
	}
	o := <-done
	if o.err != nil {
		t.Fatal(o.err)
	}
	tr, resp := f.open(t, o.out)
	if tr.Status != "cancelled" || resp.Stdout != "output so far" {
		t.Fatalf("target: %s %+v", tr.Status, resp)
	}
	// Nothing is running now.
	if r, _ := f.cancelJob(t, target, 1, "j-cancelagain1234"); r.Status != "failed" || r.Reason == nil || *r.Reason != "not_running" {
		t.Fatalf("after: %+v", r)
	}
}

func TestLaneMismatchIsRefused(t *testing.T) {
	f := newFixture(t)
	if _, err := f.runner.Handle(context.Background(), f.record(t, echo), envelope.LaneControl); err == nil || f.ran != 0 {
		t.Fatalf("err=%v ran=%d", err, f.ran)
	}
}

func TestRunAsReasons(t *testing.T) {
	_, err := resolveUser("no-such-user-imas")
	var ee *ExecError
	if !errors.As(err, &ee) || ee.Reason != ReasonInvalidUser {
		t.Fatalf("%v", err)
	}
	if os.Geteuid() == 0 {
		return
	}
	// Not root: becoming another existing user is refused.
	if _, err := resolveUser("root"); !errors.As(err, &ee) || ee.Reason != ReasonUserSwitchFailed {
		t.Fatalf("%v", err)
	}
}

func TestRunAsReasonReachesResult(t *testing.T) {
	f := newFixture(t)
	user := "no-such-user-imas"
	f.job.Policy.RunAs = &user
	out, err := f.run(f.record(t, echo))
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := f.open(t, out); r.Status != "failed" || r.Reason == nil || *r.Reason != "invalid_user" || f.ran != 0 {
		t.Fatalf("%+v ran=%d", r, f.ran)
	}
}

func TestJobsHoldTheLockShared(t *testing.T) {
	f := newFixture(t)
	f.c.LockFile = filepath.Join(f.c.StateDir, "agent.lock")
	f.runner = NewRunner(f.c, f.executorF, nil)
	var tried bool
	f.runner.Exec = func(ctx context.Context, r actions.Request) (actions.Response, error) {
		// An exclusive taker (the updater) must wait while the job runs.
		c, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer cancel()
		_, err := lockExclusive(c, f.c.LockFile)
		tried = errors.Is(err, context.DeadlineExceeded)
		return actions.Response{}, nil
	}
	if _, err := f.runner.Handle(context.Background(), f.record(t, echo), ""); err != nil {
		t.Fatal(err)
	}
	if !tried {
		t.Fatal("the exclusive lock could be taken while a job ran")
	}
}

func targetOf(id string) *envelope.Target { return &envelope.Target{JobID: id, Attempt: 1} }
