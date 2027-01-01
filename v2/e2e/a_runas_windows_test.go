//go:build windows

package e2e

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// run_as on Windows. The logon is a Service-for-User logon made by LocalSystem,
// so the success case runs only as LocalSystem (CI starts this test as a
// scheduled task, with IMAS_RUNAS_USER naming an account it created and
// IMAS_REQUIRE_RUNAS_SYSTEM=1). The failing cases run anywhere.
func isSystem(t *testing.T) bool {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String() == "S-1-5-18"
}

func TestARunAsWindows(t *testing.T) {
	e := New(t)
	run := func(name, who, command string) *Result {
		spec := e.Write(name+".yaml", "type: action\nrun_as: "+quoteYAML(who)+"\npayload:\n  action: shell\n  with:\n    shell: cmd\n    command: "+quoteYAML(command)+"\n")
		record, _ := e.Job("-spec", spec)
		res, _ := e.Deliver(record)
		if res == nil {
			t.Fatal("refused")
		}
		return res
	}
	reasonIs := func(res *Result, want string) {
		t.Helper()
		if res.Status != "failed" || res.Reason == nil || *res.Reason != want || res.Body.Stdout != "" {
			t.Fatalf("want failed/%s with nothing run: %+v", want, res)
		}
	}

	reasonIs(run("ghost", "no-such-user-imas", "echo ran"), "invalid_user")
	// A group is not a user account.
	reasonIs(run("group", "Administrators", "echo ran"), "invalid_user")

	user := os.Getenv("IMAS_RUNAS_USER")
	if !isSystem(t) {
		if os.Getenv("IMAS_REQUIRE_RUNAS_SYSTEM") == "1" {
			t.Fatal("this test must run as LocalSystem")
		}
		// Not LocalSystem: no logon can be made, and the job must not run as
		// the agent instead.
		reasonIs(run("other", "Guest", "echo ran"), "user_switch_failed")
		t.Skip("the success case needs LocalSystem")
	}
	if user == "" {
		t.Fatal("IMAS_RUNAS_USER is not set")
	}

	// A disabled account cannot be logged on.
	reasonIs(run("disabled", "Guest", "echo ran"), "user_switch_failed")

	res := run("user", user, `whoami & icacls . & echo %USERNAME%`)
	if res.Status != "succeeded" {
		t.Fatalf("%+v", res)
	}
	out := strings.ToLower(res.Body.Stdout)
	if !strings.Contains(out, "\\"+strings.ToLower(user)) {
		t.Fatalf("not run as %s: %q", user, res.Body.Stdout)
	}
	// Only the account and LocalSystem hold the job directory.
	if !strings.Contains(out, "nt authority\\system:") || !strings.Contains(out, strings.ToLower(user)+":") ||
		strings.Contains(out, "builtin\\administrators") || strings.Contains(out, "builtin\\users") || strings.Contains(out, "everyone") {
		t.Fatalf("job directory access: %q", res.Body.Stdout)
	}
	if d := jobDirs(t, e); len(d) != 0 {
		t.Fatalf("job directory left behind: %v", d)
	}
}
