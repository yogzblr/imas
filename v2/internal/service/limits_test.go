//go:build linux

package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func limitedSpec() Spec {
	return Spec{
		Name: "imas-test", Description: "d", Executable: "/opt/imas/agent", Args: []string{"serve"},
		Limits:    &Limits{MemoryBytes: 1 << 30, Tasks: 1024, CPUPercent: 200},
		JobsTmpfs: &Tmpfs{Path: "/var/lib/imas/jobs", SizeBytes: 256 << 20},
		StopPost:  []string{"/opt/imas/agent", "exit-note", "-config", "/etc/imas/a.json"},
	}
}

func TestUnitDirectivesFollowTheHost(t *testing.T) {
	for _, tc := range []struct {
		name   string
		h      host
		memory string
	}{
		{"RHEL 7, systemd 219, cgroup v1", host{version: 219}, "MemoryLimit=1073741824"},
		{"RHEL 8, systemd 239, cgroup v1", host{version: 239}, "MemoryLimit=1073741824"},
		{"SLES 12 SP5, systemd 228", host{version: 228}, "MemoryLimit=1073741824"},
		{"Ubuntu 22.04, systemd 249, unified", host{version: 249, unified: true}, "MemoryMax=1073741824"},
		{"systemd 230 unified still has the old name", host{version: 230, unified: true}, "MemoryLimit=1073741824"},
	} {
		got := unitFor(limitedSpec(), tc.h)
		for _, want := range []string{tc.memory, "TasksMax=1024", "CPUQuota=200%", "CPUAccounting=yes", "MemoryAccounting=yes",
			"RequiresMountsFor=/var/lib/imas/jobs", "Delegate=yes",
			`ExecStopPost="/opt/imas/agent" "exit-note" "-config" "/etc/imas/a.json"`} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: no %q in\n%s", tc.name, want, got)
			}
		}
		other := "MemoryMax="
		if strings.HasPrefix(tc.memory, "MemoryMax") {
			other = "MemoryLimit="
		}
		if strings.Contains(got, other) {
			t.Errorf("%s: both memory directives:\n%s", tc.name, got)
		}
	}
	// Without limits the unit is the one it was.
	if got := unit(Spec{Name: "x", Executable: "/x"}); strings.Contains(got, "Memory") || strings.Contains(got, "Tasks") || strings.Contains(got, "CPU") {
		t.Errorf("limits without being asked:\n%s", got)
	}
}

func TestMountUnitNameMatchesSystemdEscape(t *testing.T) {
	for path, want := range map[string]string{
		"/var/lib/imas/jobs":      "var-lib-imas-jobs.mount",
		"/run/imas/jobs/":         "run-imas-jobs.mount",
		"/var/lib/my-app/jobs":    `var-lib-my\x2dapp-jobs.mount`,
		"/srv/.hidden/jobs":       "srv-.hidden-jobs.mount",
		"/.x/y":                   `\x2ex-y.mount`,
		"/opt/imas agent/jobs":    `opt-imas\x20agent-jobs.mount`,
		"/var/lib/imas_1.2/jobs3": "var-lib-imas_1.2-jobs3.mount",
	} {
		if got := mountUnitName(path); got != want {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
}

func TestInstallWritesAndUninstallRemovesTheMountUnit(t *testing.T) {
	dir := t.TempDir()
	f := &fake{}
	c := newSystemd(dir, func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "--version" {
			f.calls = append(f.calls, "--version")
			return []byte("systemd 219\n+PAM\n"), nil
		}
		return f.run(ctx, args...)
	})
	ctx := context.Background()
	if err := c.Install(ctx, limitedSpec()); err != nil {
		t.Fatal(err)
	}
	mount, err := os.ReadFile(filepath.Join(dir, "var-lib-imas-jobs.mount"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"What=tmpfs", "Where=/var/lib/imas/jobs", "Type=tmpfs", "size=268435456", "mode=0711", "nosuid", "nodev"} {
		if !strings.Contains(string(mount), want) {
			t.Errorf("mount unit lacks %q:\n%s", want, mount)
		}
	}
	svc, _ := os.ReadFile(filepath.Join(dir, "imas-test.service"))
	if !strings.Contains(string(svc), "MemoryLimit=") || strings.Contains(string(svc), "MemoryMax=") {
		t.Errorf("systemd 219 must get MemoryLimit:\n%s", svc)
	}
	if err := c.Uninstall(ctx, "imas-test"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "var-lib-imas-jobs.mount")); err == nil {
		t.Fatal("the mount unit was left")
	}
}

func TestBadLimitsAndTmpfsAreRefused(t *testing.T) {
	c := newSystemd(t.TempDir(), (&fake{}).run)
	for _, mod := range []func(*Spec){
		func(s *Spec) { s.Limits.Tasks = -1 },
		func(s *Spec) { s.JobsTmpfs.Path = "relative" },
		func(s *Spec) { s.JobsTmpfs.Path = "/" },
		func(s *Spec) { s.JobsTmpfs.SizeBytes = 0 },
		func(s *Spec) { s.StopPost = []string{""} },
	} {
		s := limitedSpec()
		mod(&s)
		if err := c.Install(context.Background(), s); err == nil {
			t.Errorf("%+v installed", s)
		}
	}
}
