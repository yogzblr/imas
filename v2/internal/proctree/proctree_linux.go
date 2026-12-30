// Package proctree kills what a job started, including processes that left its
// process group with setsid.
//
// Two things do it on Linux. A cgroup, where cgroup v2 can be written, holds
// the job's processes whatever they do; only root can leave it. Without one,
// the process that runs the job is a subreaper, so orphans stay below it, and
// the tree under it is read from /proc and killed. A job that kills that
// process first can leave orphans behind; only the cgroup stops that.
//
// Windows uses a Job Object instead (internal/agent).
package proctree

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// BecomeSubreaper makes this process the parent of orphans below it.
func BecomeSubreaper() error { return unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) }

// below lists the processes under root that are still alive.
func below(root int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	children := map[int][]int{}
	zombie := map[int]bool{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// "pid (name) state ppid ..."; the name may hold anything.
		s := string(b)
		f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
		if len(f) < 2 {
			continue
		}
		ppid, _ := strconv.Atoi(f[1])
		children[ppid] = append(children[ppid], pid)
		zombie[pid] = f[0] == "Z" || f[0] == "X"
	}
	var live []int
	seen := map[int]bool{root: true}
	for queue := []int{root}; len(queue) > 0; queue = queue[1:] {
		for _, c := range children[queue[0]] {
			if seen[c] {
				continue
			}
			seen[c] = true
			queue = append(queue, c)
			if !zombie[c] {
				live = append(live, c)
			}
		}
	}
	return live
}

// KillBelow kills every process under pid, not pid itself. pid must be a
// process that has not been waited for, so that the number is still its own.
func KillBelow(pid int) {
	for range 200 {
		found := below(pid)
		if len(found) == 0 {
			return
		}
		// Stopped first, so that none forks while the others are killed.
		for _, p := range found {
			_ = syscall.Kill(p, syscall.SIGSTOP)
		}
		for _, p := range below(pid) {
			_ = syscall.Kill(p, syscall.SIGKILL)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// KillOrphans kills and reaps everything under this process. Call it only when
// nothing here is waiting for a child of its own any more.
func KillOrphans() {
	KillBelow(os.Getpid())
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if pid <= 0 || err != nil {
			return
		}
	}
}

// Group is a cgroup holding one job's processes.
type Group struct{ dir string }

// cgroupDir is the cgroup v2 directory this process is in.
func cgroupDir() (string, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return "", err
	}
	defer f.Close()
	mount := ""
	for sc := bufio.NewScanner(f); sc.Scan(); {
		head, tail, ok := strings.Cut(sc.Text(), " - ")
		if fields := strings.Fields(head); ok && strings.HasPrefix(tail, "cgroup2 ") && len(fields) > 4 {
			mount = fields[4]
			break
		}
	}
	if mount == "" {
		return "", errors.New("cgroup v2 is not mounted")
	}
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rel, ok := strings.CutPrefix(line, "0::"); ok {
			return filepath.Join(mount, rel), nil
		}
	}
	return "", errors.New("this process is in no cgroup v2")
}

// NewGroup makes a cgroup below this process's own and moves pid into it. pid
// must not have started anything yet.
func NewGroup(pid int) (*Group, error) {
	parent, err := cgroupDir()
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(parent, "imas-job-")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0); err != nil {
		_ = os.Remove(dir)
		return nil, err
	}
	return &Group{dir: dir}, nil
}

// subdirs lists the group's directory and those below it, deepest first.
func (g *Group) subdirs() []string {
	var dirs []string
	_ = filepath.WalkDir(g.dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			dirs = append([]string{p}, dirs...)
		}
		return nil
	})
	return dirs
}

// Kill kills every process in the group. It does nothing on a nil Group.
func (g *Group) Kill() {
	if g == nil {
		return
	}
	// cgroup.kill is Linux 5.14; before that the members are killed one by one.
	if f, err := os.OpenFile(filepath.Join(g.dir, "cgroup.kill"), os.O_WRONLY, 0); err == nil {
		_, err = f.WriteString("1")
		if cerr := f.Close(); err == nil && cerr == nil {
			return
		}
	}
	for range 200 {
		n := 0
		for _, d := range g.subdirs() {
			b, _ := os.ReadFile(filepath.Join(d, "cgroup.procs"))
			for _, s := range strings.Fields(string(b)) {
				if pid, err := strconv.Atoi(s); err == nil && pid > 0 {
					n++
					_ = syscall.Kill(pid, syscall.SIGKILL)
				}
			}
		}
		if n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Close kills what is left and removes the group. It does nothing on a nil
// Group.
func (g *Group) Close() {
	if g == nil {
		return
	}
	g.Kill()
	// A killed process leaves the group a moment later.
	for range 400 {
		var err error
		for _, d := range g.subdirs() {
			if rerr := os.Remove(d); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				err = rerr
			}
		}
		if err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}
