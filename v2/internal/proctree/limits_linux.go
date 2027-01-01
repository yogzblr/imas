package proctree

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Limits are the resource limits of one group. Zero means not set.
type Limits struct {
	MemoryBytes int64
	Tasks       int
	CPUPercent  int // of one CPU; 100 is one full CPU
}

// Any reports whether a limit is set.
func (l Limits) Any() bool { return l.MemoryBytes > 0 || l.Tasks > 0 || l.CPUPercent > 0 }

// Applied says which of the asked limits the kernel accepted. A limit that was
// not asked for is false.
type Applied struct{ Memory, Tasks, CPU bool }

// Missing names the limits that were asked for and not applied.
func (a Applied) Missing(l Limits) []string {
	var m []string
	if l.MemoryBytes > 0 && !a.Memory {
		m = append(m, "job_memory")
	}
	if l.Tasks > 0 && !a.Tasks {
		m = append(m, "job_tasks")
	}
	if l.CPUPercent > 0 && !a.CPU {
		m = append(m, "job_cpu")
	}
	return m
}

const cpuPeriod = 100000

var (
	// jobBase, if set, is the cgroup v2 directory that job groups are made in
	// (see Delegate). Otherwise it is this process's own.
	jobBase string
	// createFiles lets tests write the control files of a fake tree.
	createFiles bool
)

func writeControl(path, data string) error {
	flags := os.O_WRONLY
	if createFiles {
		flags |= os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// NewGroup makes a cgroup below this process's own and moves pid into it. pid
// must not have started anything yet.
func NewGroup(pid int) (*Group, error) {
	g, _, err := NewGroupLimited(pid, Limits{})
	return g, err
}

// NewGroupLimited is NewGroup with limits. The group is made even when a
// limit cannot be set; Applied says which were. cgroup v2 is used where it is
// mounted. Otherwise cgroup v1 is used, but only when a limit is asked for,
// since without one the /proc fallback kills just as well.
func NewGroupLimited(pid int, l Limits) (*Group, Applied, error) {
	parent := jobBase
	var err error
	if parent == "" {
		parent, err = cgroupDir()
	}
	if err == nil {
		return newGroupV2(parent, pid, l)
	}
	if !l.Any() {
		return nil, Applied{}, err
	}
	mi, e1 := os.ReadFile("/proc/self/mountinfo")
	sc, e2 := os.ReadFile("/proc/self/cgroup")
	if e1 != nil || e2 != nil {
		return nil, Applied{}, err
	}
	return newGroupV1(string(mi), string(sc), pid, l)
}

func newGroupV2(parent string, pid int, l Limits) (*Group, Applied, error) {
	var a Applied
	if l.Any() {
		// Fails when this cgroup holds processes; the limits then fail too.
		_ = writeControl(filepath.Join(parent, "cgroup.subtree_control"), "+memory +pids +cpu")
	}
	dir, err := os.MkdirTemp(parent, "imas-job-")
	if err != nil {
		return nil, a, err
	}
	if l.MemoryBytes > 0 {
		a.Memory = writeControl(filepath.Join(dir, "memory.max"), strconv.FormatInt(l.MemoryBytes, 10)) == nil
		if a.Memory {
			// Best effort: no swap to hide behind, and the whole group goes
			// when the limit is hit, not one process of it.
			_ = writeControl(filepath.Join(dir, "memory.swap.max"), "0")
			_ = writeControl(filepath.Join(dir, "memory.oom.group"), "1")
		}
	}
	if l.Tasks > 0 {
		a.Tasks = writeControl(filepath.Join(dir, "pids.max"), strconv.Itoa(l.Tasks)) == nil
	}
	if l.CPUPercent > 0 {
		a.CPU = writeControl(filepath.Join(dir, "cpu.max"), fmt.Sprintf("%d %d", l.CPUPercent*cpuPeriod/100, cpuPeriod)) == nil
	}
	if err := writeControl(filepath.Join(dir, "cgroup.procs"), strconv.Itoa(pid)); err != nil {
		_ = os.Remove(dir)
		return nil, Applied{}, err
	}
	return &Group{dir: dir}, a, nil
}

// v1Dirs finds, for each of the controllers, the directory of this process's
// own cgroup in that controller's tree. A controller that is not mounted is
// left out.
func v1Dirs(mountinfo, selfCgroup string, controllers ...string) map[string]string {
	mounts := map[string]string{} // controller -> mount point
	for _, line := range strings.Split(mountinfo, "\n") {
		head, tail, ok := strings.Cut(line, " - ")
		fields := strings.Fields(head)
		rest := strings.Fields(tail)
		if !ok || len(fields) < 5 || len(rest) < 3 || rest[0] != "cgroup" {
			continue
		}
		for _, opt := range strings.Split(rest[2], ",") {
			if _, seen := mounts[opt]; !seen {
				mounts[opt] = fields[4]
			}
		}
	}
	paths := map[string]string{}
	for _, line := range strings.Split(selfCgroup, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 || parts[1] == "" {
			continue
		}
		for _, c := range strings.Split(parts[1], ",") {
			paths[c] = parts[2]
		}
	}
	out := map[string]string{}
	for _, c := range controllers {
		if m, ok := mounts[c]; ok {
			if p, ok := paths[c]; ok {
				out[c] = filepath.Join(m, p)
			}
		}
	}
	return out
}

func newGroupV1(mountinfo, selfCgroup string, pid int, l Limits) (*Group, Applied, error) {
	var a Applied
	dirs := v1Dirs(mountinfo, selfCgroup, "memory", "pids", "cpu")
	if len(dirs) == 0 {
		return nil, a, errors.New("no cgroup v1 controller can be used")
	}
	g := &Group{}
	made := map[string]string{}
	for _, c := range []string{"memory", "pids", "cpu"} {
		parent, ok := dirs[c]
		if !ok {
			continue
		}
		d, err := os.MkdirTemp(parent, "imas-job-")
		if err != nil {
			continue
		}
		made[c] = d
		if g.dir == "" {
			g.dir = d
		} else {
			g.extra = append(g.extra, d)
		}
	}
	if len(made) == 0 {
		return nil, a, errors.New("no cgroup v1 directory can be made")
	}
	if d, ok := made["memory"]; ok && l.MemoryBytes > 0 {
		a.Memory = writeControl(filepath.Join(d, "memory.limit_in_bytes"), strconv.FormatInt(l.MemoryBytes, 10)) == nil
		if a.Memory {
			// With swap the limit is not one. Not every kernel has the file.
			_ = writeControl(filepath.Join(d, "memory.memsw.limit_in_bytes"), strconv.FormatInt(l.MemoryBytes, 10))
		}
	}
	if d, ok := made["pids"]; ok && l.Tasks > 0 {
		a.Tasks = writeControl(filepath.Join(d, "pids.max"), strconv.Itoa(l.Tasks)) == nil
	}
	if d, ok := made["cpu"]; ok && l.CPUPercent > 0 {
		ok1 := writeControl(filepath.Join(d, "cpu.cfs_period_us"), strconv.Itoa(cpuPeriod)) == nil
		a.CPU = ok1 && writeControl(filepath.Join(d, "cpu.cfs_quota_us"), strconv.Itoa(l.CPUPercent*cpuPeriod/100)) == nil
	}
	for _, d := range made {
		if err := writeControl(filepath.Join(d, "cgroup.procs"), strconv.Itoa(pid)); err != nil {
			g.Close()
			return nil, Applied{}, err
		}
	}
	return g, a, nil
}

// Delegate moves this process into a cgroup of its own below the one it is in,
// and makes job groups siblings of that one. Two things follow on cgroup v2:
// a cgroup with processes in it cannot hand controllers to its children, and
// the limit of the service cgroup is the outer bound of the core and the jobs,
// while a job is stopped by its own limit. It does nothing on cgroup v1.
func Delegate() error {
	base, err := cgroupDir()
	if err != nil {
		return err
	}
	leaf := filepath.Join(base, "core")
	if err := os.Mkdir(leaf, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := writeControl(filepath.Join(leaf, "cgroup.procs"), strconv.Itoa(os.Getpid())); err != nil {
		return err
	}
	jobBase = base
	return nil
}

// ServiceLimits are the limits of the cgroup the service runs in, as the
// kernel has them. A limit that is not set is 0.
type ServiceLimits struct {
	MemoryBytes int64
	Tasks       int64
	CPUPercent  int64
}

// ReadServiceLimits reads them from cgroup v2, or from cgroup v1 where that is
// what is mounted.
func ReadServiceLimits() (ServiceLimits, error) {
	dir := jobBase
	if dir == "" {
		var err error
		if dir, err = cgroupDir(); err != nil {
			mi, e1 := os.ReadFile("/proc/self/mountinfo")
			sc, e2 := os.ReadFile("/proc/self/cgroup")
			if e1 != nil || e2 != nil {
				return ServiceLimits{}, err
			}
			return readV1(v1Dirs(string(mi), string(sc), "memory", "pids", "cpu")), nil
		}
	}
	num := func(name string) int64 {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return 0
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		if err != nil {
			return 0 // "max"
		}
		return n
	}
	sl := ServiceLimits{MemoryBytes: num("memory.max"), Tasks: num("pids.max")}
	if b, err := os.ReadFile(filepath.Join(dir, "cpu.max")); err == nil {
		if f := strings.Fields(string(b)); len(f) == 2 && f[0] != "max" {
			q, _ := strconv.ParseInt(f[0], 10, 64)
			p, _ := strconv.ParseInt(f[1], 10, 64)
			if p > 0 {
				sl.CPUPercent = q * 100 / p
			}
		}
	}
	return sl, nil
}

func readV1(dirs map[string]string) ServiceLimits {
	num := func(dir, name string) int64 {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return 0
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		if err != nil || n < 0 || n >= 1<<60 { // the kernel's "no limit" is a huge number
			return 0
		}
		return n
	}
	var sl ServiceLimits
	if d, ok := dirs["memory"]; ok {
		sl.MemoryBytes = num(d, "memory.limit_in_bytes")
	}
	if d, ok := dirs["pids"]; ok {
		sl.Tasks = num(d, "pids.max")
	}
	if d, ok := dirs["cpu"]; ok {
		q, p := num(d, "cpu.cfs_quota_us"), num(d, "cpu.cfs_period_us")
		if q > 0 && p > 0 {
			sl.CPUPercent = q * 100 / p
		}
	}
	return sl
}
