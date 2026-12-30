package health

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Windows refuses to rename over a file that is open, as the health file is
// while the updater or a virus scanner reads it. That passes; Write must wait.
func TestWriteWhileTheFileIsOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "health.json")
	if err := Write(path, Record{Version: "1"}); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	time.AfterFunc(500*time.Millisecond, func() { closed <- f.Close() })
	defer func() { <-closed }()
	if err := Write(path, Record{Version: "2"}); err != nil {
		t.Fatal(err)
	}
	if r, err := Read(path); err != nil || r.Version != "2" {
		t.Fatalf("read %+v: %v", r, err)
	}
}
