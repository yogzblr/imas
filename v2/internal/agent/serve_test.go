//go:build !windows

package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/health"
	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
)

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestServeRunsJobsFromTheInbox(t *testing.T) {
	f := newFixture(t)
	f.c.Inbox, f.c.Outbox = filepath.Join(f.c.StateDir, "in"), filepath.Join(f.c.StateDir, "out")
	f.c.HealthFile = filepath.Join(f.c.StateDir, "health.json")
	f.c.JobDir = filepath.Join(f.c.StateDir, "jobs")
	// A leftover from a crashed run is swept at start.
	stale := filepath.Join(f.c.JobDir, "j-old00000-1")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log := joblog.New(&logs, "", 0, &secret.Masker{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, f.c, f.executorF, log) }()

	waitFor(t, "health file", func() bool { _, err := health.Read(f.c.HealthFile); return err == nil })
	if exists(stale) {
		t.Fatal("leftover job directory was not swept")
	}

	good := f.record(t, echo)
	// Write under another name and rename, as the contract says.
	if err := os.WriteFile(filepath.Join(f.c.Inbox, ".tmp"), good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(f.c.Inbox, ".tmp"), filepath.Join(f.c.Inbox, "a.json")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "result", func() bool { return exists(filepath.Join(f.c.Outbox, "a.json")) })
	waitFor(t, "inbox emptied", func() bool { return !exists(filepath.Join(f.c.Inbox, "a.json")) })
	out, _ := os.ReadFile(filepath.Join(f.c.Outbox, "a.json"))
	// The command exits 3.
	if r, resp := f.open(t, out); r.Status != "failed" || resp.Stdout != "hello\n" || r.ExitCode != 3 {
		t.Fatalf("%s %+v", r.Status, resp)
	}

	// A replay and a tampered file produce no result and are removed.
	for name, rec := range map[string][]byte{"replay.json": good, "bad.json": append([]byte(nil), good[:len(good)/2]...)} {
		if err := os.WriteFile(filepath.Join(f.c.Inbox, name), rec, 0o600); err != nil {
			t.Fatal(err)
		}
		waitFor(t, name+" removed", func() bool { return !exists(filepath.Join(f.c.Inbox, name)) })
		if exists(filepath.Join(f.c.Outbox, name)) {
			t.Fatalf("%s produced a result", name)
		}
	}
	if f.ran != 1 {
		t.Fatalf("ran %d", f.ran)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A cancel on the control lane stops a job that is running on the executor
// lane, through the inbox.
func TestServeCancelThroughTheInbox(t *testing.T) {
	f := newFixture(t)
	f.c.Inbox, f.c.Outbox = filepath.Join(f.c.StateDir, "in"), filepath.Join(f.c.StateDir, "out")
	f.c.HealthFile = filepath.Join(f.c.StateDir, "health.json")
	started := make(chan string, 1)
	f.executorF = blocking(started)
	f.job.Limits.TimeoutSeconds = 60
	target := f.job.JobID
	run := f.record(t, echo)
	cancelRec := func() []byte {
		f.job.JobID, f.job.Lane, f.job.Type = "j-cancel123456", "control", "cancel"
		f.job.Target = nil
		f.job.Target = targetOf(target)
		return f.record(t, `{}`)
	}()

	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, f.c, f.executorF, joblog.New(&bytes.Buffer{}, "", 0, &secret.Masker{})) }()
	waitFor(t, "serve", func() bool { return exists(f.c.Inbox) })

	if err := os.WriteFile(filepath.Join(f.c.Inbox, "run.json"), run, 0o600); err != nil {
		t.Fatal(err)
	}
	<-started
	if err := os.WriteFile(filepath.Join(f.c.Inbox, "cancel.json"), cancelRec, 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both results", func() bool {
		return exists(filepath.Join(f.c.Outbox, "run.json")) && exists(filepath.Join(f.c.Outbox, "cancel.json"))
	})
	for name, want := range map[string]string{"run.json": "cancelled", "cancel.json": "succeeded"} {
		out, _ := os.ReadFile(filepath.Join(f.c.Outbox, name))
		if r, _ := f.open(t, out); r.Status != want {
			t.Fatalf("%s: %s", name, r.Status)
		}
	}
	stop()
	<-done
}
