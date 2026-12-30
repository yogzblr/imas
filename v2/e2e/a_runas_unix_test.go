//go:build !windows

package e2e

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

// Step 4: run_as on Linux. The job runs as the named user with that user's
// groups and a minimal environment, and the agent itself keeps its own rights.
// A user that does not exist is invalid_user; a switch the agent may not make
// is user_switch_failed. The first case needs root.
func TestARunAsLinux(t *testing.T) {
	e := New(t)
	run := func(name, who string) *Result {
		spec := e.Write(name+".yaml", "type: action\nrun_as: "+who+"\npayload:\n  action: shell\n  with:\n    command: 'id -u; id -g; echo \"$HOME|$USER|$TMPDIR\"; echo secret > \"$TMPDIR/f\"'\n")
		record, _ := e.Job("-spec", spec)
		res, _ := e.Deliver(record)
		if res == nil {
			t.Fatal("refused")
		}
		return res
	}

	res := run("ghost", "no-such-user-imas")
	if res.Status != "failed" || res.Reason == nil || *res.Reason != "invalid_user" || res.Body.Stdout != "" {
		t.Fatalf("%+v", res)
	}

	if os.Geteuid() != 0 {
		// Not root: any other existing user is a failed switch.
		res := run("other", "root")
		if res.Status != "failed" || res.Reason == nil || *res.Reason != "user_switch_failed" || res.Body.Stdout != "" {
			t.Fatalf("%+v", res)
		}
		return
	}
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Skip("no user nobody")
	}
	// The user has to be able to reach the agent binary and the job directory,
	// so the test's own directories (not /tmp) are opened for traversal. A real
	// deployment installs the binary and the state directory so that they are.
	tmp := filepath.Clean(os.TempDir())
	for _, start := range []string{filepath.Dir(e.Agent), e.Dir, e.Path("state")} {
		for dir := start; dir != tmp && dir != "/" && dir != "."; dir = filepath.Dir(dir) {
			if err := os.Chmod(dir, 0o755); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
	}
	res = run("nobody", "nobody")
	if res.Status != "succeeded" {
		t.Fatalf("%+v", res)
	}
	lines := strings.Split(strings.TrimSpace(res.Body.Stdout), "\n")
	if len(lines) != 3 || lines[0] != nobody.Uid || lines[1] != nobody.Gid {
		t.Fatalf("ids: %q", res.Body.Stdout)
	}
	parts := strings.Split(lines[2], "|")
	if parts[0] != nobody.HomeDir || parts[1] != "nobody" || !strings.Contains(parts[2], filepath.Join("state", "jobs")) {
		t.Fatalf("env: %q", lines[2])
	}
	if d := jobDirs(t, e); len(d) != 0 {
		t.Fatalf("job directory left behind: %v", d)
	}
}
