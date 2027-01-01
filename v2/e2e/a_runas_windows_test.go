//go:build windows

package e2e

import "testing"

// run_as is not supported on Windows (decision of 1 January 2027): a job that
// sets it fails, whoever the account is, and nothing runs.
func TestARunAsWindowsRefused(t *testing.T) {
	e := New(t)
	for _, who := range []string{"no-such-user-imas", "Guest", "Administrator", "SYSTEM"} {
		spec := e.Write("runas.yaml", "type: action\nrun_as: "+quoteYAML(who)+"\npayload:\n  action: shell\n  with:\n    shell: cmd\n    command: echo ran\n")
		record, _ := e.Job("-spec", spec)
		res, _ := e.Deliver(record)
		if res == nil {
			t.Fatal("refused before a result")
		}
		if res.Status != "failed" || res.Reason == nil || *res.Reason != "user_switch_failed" || res.Body.Stdout != "" {
			t.Fatalf("%s: %+v", who, res)
		}
		if d := jobDirs(t, e); len(d) != 0 {
			t.Fatalf("job directory left behind: %v", d)
		}
	}
}
