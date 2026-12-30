//go:build !windows

package configsync

import (
	"os"
	"path/filepath"
	"testing"
)

// The file that {main} stands for is not written through a link planted there.
func TestMainFileIsNotWrittenThroughALink(t *testing.T) {
	e := newEnv(t)
	c := e.cfg.Collectors["fluent-bit"]
	c.Validate.Command = []string{c.Validate.Command[0], "helper", "validate-main", "{main}"}
	e.cfg.Collectors["fluent-bit"] = c
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("precious\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, stagingDir(e.fb)+".main"); err != nil {
		t.Fatal(err)
	}
	e.srv.serve(e.set(1, nil, []Source{src("fluent-bit", "010-a.conf", "x\n", 1)}))
	if _, err := e.once(e.syncer()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "precious\n" {
		t.Errorf("the link's target now holds %q", got)
	}
	if got := readDir(t, e.fb)["010-a.conf"]; got != "x\n" {
		t.Errorf("not applied: %q", got)
	}
}
