package gossx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The gossfile of a job is read from memory: nothing of it is written to the
// temporary directory, which in a job is the job directory.
func TestGossfileIsNeverWrittenToDisk(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)
	target := filepath.Join(t.TempDir(), "present.txt")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	const marker = "distinctive-marker-1f9c"
	res, s := run(t, "# "+marker+"\nfile:\n  '{{ .Vars.p }}':\n    exists: true\n", map[string]any{"p": target})
	if !res.Passed || s.Summary.Tests != 1 {
		t.Fatalf("%+v %+v", res, s)
	}
	n := 0
	_ = filepath.WalkDir(tmp, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
			if b, _ := os.ReadFile(p); strings.Contains(string(b), marker) {
				t.Errorf("the gossfile is on disk: %s", p)
			}
		}
		return nil
	})
	if n != 0 {
		t.Errorf("%d files were left in the temporary directory", n)
	}
	memSpecs.Range(func(k, _ any) bool { t.Errorf("spec %v was not dropped", k); return true })
}

// A relative include in a gossfile given as text finds nothing, as before.
func TestRelativeIncludeOfAMemoryGossfileFindsNothing(t *testing.T) {
	name := keepSpec("gossfile:\n  other.yaml: {}\n")
	defer dropSpec(name)
	if _, err := load("linux", name, ""); err == nil || !strings.Contains(err.Error(), "no matched files") {
		t.Fatalf("err = %v", err)
	}
}
