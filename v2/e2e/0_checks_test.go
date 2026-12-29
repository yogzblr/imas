package e2e

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"testing"
)

// marker is a shell job that leaves a file behind, so that "ran nothing" can be
// seen. The path has no spaces or quotes on either platform's temp directory.
func marker(e *Env, name string) (spec, path string) {
	path = e.Path(name)
	return e.Write(name+".yaml", "type: action\npayload:\n  action: shell\n  with:\n    command: 'echo ran > \""+path+"\"'\n"), path
}

func absent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s exists: a job ran", path)
	}
}

// ran is the positive control: a good job does run. Windows execution arrives
// with step 2; until then the job must fail and run nothing.
func ran(t *testing.T, res *Result, path string) {
	t.Helper()
	if res == nil {
		t.Fatal("a good job was refused")
	}
	if runtime.GOOS == "windows" && res.Status == "failed" && strings.Contains(res.Body.Error, "not supported yet") {
		absent(t, path)
		return
	}
	if res.Status != "succeeded" {
		t.Fatalf("status=%s error=%q", res.Status, res.Body.Error)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

// Check 2: tampered, expired, wrong-agent, unknown-key and replayed jobs run
// nothing.
func TestCheck2BadJobsRunNothing(t *testing.T) {
	e := New(t)
	for _, fault := range []string{"tampered", "expired", "wrong-agent", "unknown-key"} {
		spec, path := marker(e, fault)
		record, _ := e.Job("-spec", spec, "-fault", fault)
		if res, log := e.Deliver(record); res != nil || !strings.Contains(log, "refused") {
			t.Errorf("%s: result=%+v log=%s", fault, res, log)
		}
		absent(t, path)
	}

	spec, path := marker(e, "replayed")
	record, _ := e.Job("-spec", spec)
	res, _ := e.Deliver(record)
	ran(t, res, path)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if res, log := e.Deliver(record); res != nil || !strings.Contains(log, "already been taken") {
		t.Fatalf("replay: result=%+v log=%s", res, log)
	}
	absent(t, path)
}

// Check 4: an action outside the allowlist runs nothing.
func TestCheck4Allowlist(t *testing.T) {
	e := New(t, "-allow", "http")
	spec, path := marker(e, "denied")
	record, _ := e.Job("-spec", spec)
	res, _ := e.Deliver(record)
	if res == nil || res.Status != "failed" || !strings.Contains(res.Body.Error, "not allowed") {
		t.Fatalf("%+v", res)
	}
	absent(t, path)

	// The same job does run where shell is allowed.
	ok := New(t)
	spec, path = marker(ok, "allowed")
	record, _ = ok.Job("-spec", spec)
	res, _ = ok.Deliver(record)
	ran(t, res, path)

	// appdeploy is an action like any other. bundle_dir is relative to the spec.
	ok.MustRun(ok.Ctl, "examples", "-dir", ok.Path("ex"))
	record, _ = ok.Job("-spec", ok.Path("ex/appdeploy.yaml"))
	res, _ = ok.Deliver(record)
	if res == nil || res.Status != "failed" || !strings.Contains(res.Body.Error, "not allowed") {
		t.Fatalf("%+v", res)
	}
}

// The control lane takes a cancel job; until step 9 it reports failure.
func TestCancelIsAcceptedAndNotBuilt(t *testing.T) {
	e := New(t)
	spec := e.Write("cancel.yaml", "type: cancel\ntarget: {job_id: j-abcdefgh00000000, attempt: 1}\npayload: {}\n")
	record, _ := e.Job("-spec", spec)
	res, _ := e.Deliver(record)
	if res == nil || res.Type != "cancel" || res.Status == "succeeded" {
		t.Fatalf("%+v", res)
	}
}

// The updater's check of a staged agent. The child is not built on Windows
// until step 2, so there it must fail.
func TestSelftestAndVersion(t *testing.T) {
	e := New(t)
	out, log, err := e.Run(e.Agent, "selftest", "-config", e.Path("agent.json"))
	switch {
	case err == nil && strings.TrimSpace(out) == "ok":
	case runtime.GOOS == "windows" && strings.Contains(log, "not supported yet"):
	default:
		t.Fatalf("%v: %s%s", err, out, log)
	}
	if strings.TrimSpace(e.MustRun(e.Agent, "version")) == "" {
		t.Fatal("no version")
	}
	if _, _, err := e.Run(e.Update); err == nil {
		t.Fatal("the updater stub reported success")
	}
}
