package agent

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The jobs root is not open to ordinary users, and inherits nothing that
// would open it again.
func TestJobsRootHasARestrictedACL(t *testing.T) {
	d := newDirs(filepath.Join(t.TempDir(), "jobs"))
	dir, release, err := d.create("j-acl12345", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, p := range []string{d.root, dir} {
		out, err := exec.Command("icacls", p).CombinedOutput()
		if err != nil {
			t.Fatalf("icacls %s: %v: %s", p, err, out)
		}
		text := string(out)
		for _, bad := range []string{"Everyone", `BUILTIN\Users`, "Authenticated Users"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s is open to %s:\n%s", p, bad, text)
			}
		}
		if !strings.Contains(text, "NT AUTHORITY\\SYSTEM") {
			t.Errorf("%s: SYSTEM is missing:\n%s", p, text)
		}
	}
}
