package updater

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/lock"
)

// A staged binary changed after it was verified is not installed.
func TestStagedFileChangedAfterVerificationIsNotInstalled(t *testing.T) {
	e := newEnv(t)
	c := e.publish("1.1.0")
	job, err := lock.Shared(context.Background(), e.u.Cfg.LockFile) // a running job
	if err != nil {
		t.Fatal(err)
	}
	e.u.LockTimeout = time.Minute
	verified := make(chan struct{})
	e.u.Log = logOn("update: staged", func() { close(verified) })
	done := make(chan error, 1)
	go func() { _, err := e.apply(e.record(e.manifest(c))); done <- err }()
	select {
	case <-verified:
	case err := <-done:
		t.Fatalf("ended early: %v", err)
	}
	f, err := os.OpenFile(e.u.path("staging", binaryName(e.u.GOOS)), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("changed")
	f.Close()
	job.Unlock()
	if err := <-done; err == nil {
		t.Error("the changed file was installed")
	}
	e.untouched(t, "1.0.0")
}

// logOn calls f when msg is logged.
func logOn(msg string, f func()) *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.MessageKey && a.Value.String() == msg {
			f()
		}
		return a
	}}))
}

// The copy into place refuses a file that is not the verified one.
func TestCopyCheckedLeavesTheDestination(t *testing.T) {
	dir := t.TempDir()
	src, dst := dir+"/src", dir+"/dst"
	os.WriteFile(src, []byte("new"), 0o600)
	os.WriteFile(dst, []byte("old"), 0o600)
	if _, err := copyChecked(src, dst, 0o600, hexOf([]byte("other"))); err == nil {
		t.Error("copied")
	}
	if got, _ := os.ReadFile(dst); string(got) != "old" {
		t.Errorf("destination = %q", got)
	}
}
