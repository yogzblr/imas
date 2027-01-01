package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// A jobs root that is a link is not swept: what it points at is not ours.
func TestSweepRefusesALinkedRoot(t *testing.T) {
	outside := t.TempDir()
	keep := filepath.Join(outside, "other-1")
	if err := os.Mkdir(keep, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "jobs")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("no links here:", err)
	}
	if err := newDirs(link).sweep(); err == nil {
		t.Fatal("swept through a linked root")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("removed something outside the root")
	}
}

// The sweep removes job directories only. What else the agent keeps for a job
// whose result is not delivered yet, the sealed result in the outbox and the
// record that the job was taken, is not in the root and is not touched.
func TestSweepLeavesUnreportedResultsAndClaims(t *testing.T) {
	f := newFixture(t)
	c := f.c
	c.Outbox = filepath.Join(c.StateDir, "outbox")
	for _, d := range []string{c.Outbox, filepath.Join(c.StateDir, "seen")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	result := filepath.Join(c.Outbox, "j-1.json")
	claim := filepath.Join(c.StateDir, "seen", "j-abcdefgh12345678.1")
	for _, p := range []string{result, claim} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := NewRunner(c, nil, nil)
	if err := os.MkdirAll(filepath.Join(r.jobs.root, "stray-1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := r.Sweep(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{result, claim} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(r.jobs.root, "stray-1")); err == nil {
		t.Error("the stray job directory was not swept")
	}
}

// A directory that is being made counts as running, so a sweep that comes in
// between never takes it.
func TestSweepSkipsADirectoryBeingMade(t *testing.T) {
	d := newDirs(t.TempDir())
	d.mu.Lock()
	d.active["j-making12-1"] = true
	d.mu.Unlock()
	path := filepath.Join(d.root, "j-making12-1")
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.sweep(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("swept a directory that was being made")
	}
}
