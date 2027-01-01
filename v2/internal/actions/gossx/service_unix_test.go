//go:build !windows

package gossx

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

type fakeService struct {
	name            string
	exists, running bool
}

func (f fakeService) Service() string              { return f.name }
func (f fakeService) Exists() (bool, error)        { return f.exists, nil }
func (f fakeService) Enabled() (bool, error)       { return false, nil }
func (f fakeService) Running() (bool, error)       { return f.running, nil }
func (f fakeService) RunLevels() ([]string, error) { return nil, nil }

// The wrapper itself, without a service manager: a service that is not there
// is an error for running and enabled, and exists is left as it is.
func TestStrictService(t *testing.T) {
	gone := &strictService{inner: fakeService{name: "typo"}, exists: func() (bool, error) { return false, nil }}
	if _, err := gone.Running(); err == nil || !strings.Contains(err.Error(), "no such service") {
		t.Errorf("running: %v", err)
	}
	if _, err := gone.Enabled(); err == nil {
		t.Error("enabled: no error")
	}
	if ok, err := gone.Exists(); ok || err != nil {
		t.Errorf("exists: %v %v", ok, err)
	}
	// A manager that cannot answer is an error too, never "not running".
	broken := &strictService{inner: fakeService{name: "x"}, exists: func() (bool, error) { return false, errors.New("no systemctl") }}
	if _, err := broken.Running(); err == nil || !strings.Contains(err.Error(), "cannot tell") {
		t.Errorf("broken: %v", err)
	}
	there := &strictService{inner: fakeService{name: "x", exists: true, running: true}, exists: func() (bool, error) { return true, nil }}
	if r, err := there.Running(); !r || err != nil {
		t.Errorf("present: %v %v", r, err)
	}
}

func systemctlOut(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("systemctl", args...).Output()
	if err != nil {
		t.Skipf("no systemd here: systemctl %v: %v", args, err)
	}
	return string(out)
}

// A misspelt unit with running: false must fail; a real unit that is stopped
// must still pass with running: false. Needs systemd (CI runs it).
func TestServiceMustExist(t *testing.T) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		t.Skip("no systemctl")
	}
	if out, err := exec.Command("systemctl", "show", "-p", "LoadState", "--", "systemd-journald.service").Output(); err != nil || !strings.Contains(string(out), "loaded") {
		t.Skipf("systemd is not answering: %v %s", err, out)
	}
	// A loaded unit that is not active.
	var stopped string
	for _, l := range strings.Split(systemctlOut(t, "list-units", "--all", "--type=service", "--state=inactive", "--no-legend", "--plain"), "\n") {
		if f := strings.Fields(l); len(f) > 3 && f[1] == "loaded" && f[2] == "inactive" {
			stopped = strings.TrimSuffix(f[0], ".service")
			break
		}
	}
	if stopped == "" {
		t.Skip("no stopped unit to check against")
	}
	for _, c := range []struct {
		pass bool
		file string
	}{
		{false, one("service", "imas-no-such-unit", "running: false")},
		{false, one("service", "imas-no-such-unit", "enabled: false")},
		{false, one("service", "imas-no-such-unit", "running: true")},
		{true, one("service", stopped, "running: false")},
		{false, one("service", stopped, "running: true")},
		{true, one("service", "systemd-journald", "running: true")},
		{false, one("service", "systemd-journald", "running: false")},
	} {
		res, s := run(t, c.file, nil)
		if res.Passed != c.pass || s.Summary.Tests == 0 {
			t.Errorf("passed = %v, want %v\n%s%s", res.Passed, c.pass, c.file, res.Report)
		}
	}
}
