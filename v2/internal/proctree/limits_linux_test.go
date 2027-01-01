package proctree

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A RHEL 7 style cgroup v1 layout: one tree per controller, cpu and cpuacct
// together.
func fakeV1(t *testing.T) (mountinfo, selfCgroup, root string) {
	t.Helper()
	root = t.TempDir()
	var mi []string
	for _, c := range []struct{ mount, opts string }{
		{"memory", "memory"}, {"pids", "pids"}, {"cpu,cpuacct", "cpu,cpuacct"},
	} {
		dir := filepath.Join(root, c.mount)
		if err := os.MkdirAll(filepath.Join(dir, "system.slice", "imas-agent.service"), 0o755); err != nil {
			t.Fatal(err)
		}
		mi = append(mi, "30 20 0:26 / "+dir+" rw,nosuid,nodev,noexec shared:10 - cgroup cgroup rw,"+c.opts)
	}
	mi = append(mi, "31 20 0:27 / /sys/fs/cgroup/unified rw - cgroup2 cgroup2 rw")
	selfCgroup = "3:cpu,cpuacct:/system.slice/imas-agent.service\n2:pids:/system.slice/imas-agent.service\n1:memory:/system.slice/imas-agent.service\n0::/system.slice/imas-agent.service\n"
	return strings.Join(mi, "\n"), selfCgroup, root
}

func TestV1DirsFindsEachControllersOwnTree(t *testing.T) {
	mi, sc, root := fakeV1(t)
	d := v1Dirs(mi, sc, "memory", "pids", "cpu", "blkio")
	want := map[string]string{
		"memory": filepath.Join(root, "memory", "system.slice", "imas-agent.service"),
		"pids":   filepath.Join(root, "pids", "system.slice", "imas-agent.service"),
		"cpu":    filepath.Join(root, "cpu,cpuacct", "system.slice", "imas-agent.service"),
	}
	if len(d) != 3 {
		t.Fatalf("%v", d)
	}
	for k, v := range want {
		if d[k] != v {
			t.Errorf("%s: %s, want %s", k, d[k], v)
		}
	}
}

func TestGroupV1WritesTheV1Files(t *testing.T) {
	createFiles = true
	defer func() { createFiles = false }()
	mi, sc, _ := fakeV1(t)
	g, a, err := newGroupV1(mi, sc, 4242, Limits{MemoryBytes: 64 << 20, Tasks: 50, CPUPercent: 150})
	if err != nil {
		t.Fatal(err)
	}
	if !a.Memory || !a.Tasks || !a.CPU {
		t.Fatalf("applied %+v", a)
	}
	read := func(dir, name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	dirs := append([]string{g.dir}, g.extra...)
	got := map[string]string{}
	for _, d := range dirs {
		for _, f := range []string{"memory.limit_in_bytes", "pids.max", "cpu.cfs_quota_us", "cpu.cfs_period_us", "cgroup.procs"} {
			if b, err := os.ReadFile(filepath.Join(d, f)); err == nil {
				got[f] = string(b)
			}
		}
	}
	_ = read
	if got["memory.limit_in_bytes"] != "67108864" || got["pids.max"] != "50" ||
		got["cpu.cfs_quota_us"] != "150000" || got["cpu.cfs_period_us"] != "100000" {
		t.Fatalf("%v", got)
	}
	if got["cgroup.procs"] != "4242" {
		t.Fatalf("pid not moved: %v", got)
	}
}

func TestMissingNamesWhatWasNotApplied(t *testing.T) {
	l := Limits{MemoryBytes: 1, Tasks: 1, CPUPercent: 1}
	got := Applied{Memory: true}.Missing(l)
	if strings.Join(got, ",") != "job_tasks,job_cpu" {
		t.Fatalf("%v", got)
	}
	if len(Applied{}.Missing(Limits{})) != 0 {
		t.Fatal("asked for nothing, missing something")
	}
}

func TestReadV1Unlimited(t *testing.T) {
	d := t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "memory.limit_in_bytes"), []byte("9223372036854771712\n"), 0o600)
	_ = os.WriteFile(filepath.Join(d, "pids.max"), []byte("max\n"), 0o600)
	_ = os.WriteFile(filepath.Join(d, "cpu.cfs_quota_us"), []byte("-1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(d, "cpu.cfs_period_us"), []byte("100000\n"), 0o600)
	if sl := readV1(map[string]string{"memory": d, "pids": d, "cpu": d}); sl != (ServiceLimits{}) {
		t.Fatalf("%+v", sl)
	}
	_ = os.WriteFile(filepath.Join(d, "memory.limit_in_bytes"), []byte("1048576\n"), 0o600)
	_ = os.WriteFile(filepath.Join(d, "cpu.cfs_quota_us"), []byte("200000\n"), 0o600)
	if sl := readV1(map[string]string{"memory": d, "cpu": d}); sl.MemoryBytes != 1<<20 || sl.CPUPercent != 200 {
		t.Fatalf("%+v", sl)
	}
}

// rootCgroup makes a cgroup v2 test possible: only root can make the
// directories and write the limits.
func rootCgroup(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root and cgroup v2 (run with sudo)")
	}
	if _, err := cgroupDir(); err != nil {
		t.Skip(err)
	}
}

func TestV2LimitsAreEnforced(t *testing.T) {
	rootCgroup(t)
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	g, a, err := NewGroupLimited(cmd.Process.Pid, Limits{MemoryBytes: 32 << 20, Tasks: 7, CPUPercent: 50})
	if err != nil {
		t.Skip("no cgroup can be made here:", err)
	}
	defer g.Close()
	if !a.Memory || !a.Tasks || !a.CPU {
		t.Skipf("the kernel or the parent cgroup did not take every limit: %+v", a)
	}
	for f, want := range map[string]string{"memory.max": "33554432", "pids.max": "7", "cpu.max": "50000 100000"} {
		b, _ := os.ReadFile(filepath.Join(g.dir, f))
		if strings.TrimSpace(string(b)) != want {
			t.Errorf("%s = %q, want %q", f, b, want)
		}
	}
	procs, _ := os.ReadFile(filepath.Join(g.dir, "cgroup.procs"))
	if strings.TrimSpace(string(procs)) == "" {
		t.Error("the process is not in the group")
	}
}

// A process that allocates past the group's limit is killed, and the test
// process, which is outside the group, is not.
func TestV2MemoryLimitKillsTheJobNotTheParent(t *testing.T) {
	rootCgroup(t)
	cmd := exec.Command("sh", "-c", "read x; exec python3 -c 'b=bytearray(200*1024*1024); import time; time.sleep(1)'")
	in, _ := cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	g, a, err := NewGroupLimited(cmd.Process.Pid, Limits{MemoryBytes: 48 << 20})
	if err != nil || !a.Memory {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Skipf("no memory limit here: %v %+v", err, a)
	}
	defer g.Close()
	_, _ = in.Write([]byte("go\n"))
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if err == nil || !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
			t.Fatalf("job was not killed by the limit: %v %v", err, cmd.ProcessState)
		}
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("the limit did not stop the job")
	}
}

func TestV2TaskLimitStopsAForkBomb(t *testing.T) {
	rootCgroup(t)
	cmd := exec.Command("sh", "-c", "read x; i=0; while [ $i -lt 40 ]; do sleep 5 & i=$((i+1)); done 2>/dev/null; wait; exit 0")
	in, _ := cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	g, a, err := NewGroupLimited(cmd.Process.Pid, Limits{Tasks: 10})
	if err != nil || !a.Tasks {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Skipf("no task limit here: %v %+v", err, a)
	}
	_, _ = in.Write([]byte("go\n"))
	time.Sleep(time.Second)
	b, _ := os.ReadFile(filepath.Join(g.dir, "pids.current"))
	n := strings.TrimSpace(string(b))
	g.Close()
	_ = cmd.Wait()
	if c, err := strconv.Atoi(n); err != nil || c > 10 {
		t.Fatalf("pids.current = %q with a limit of 10", n)
	}
}
