package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
)

// The test binary is its own executor child, as the agent binary is.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == ChildCommand {
		if err := RunChild(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// running reports whether pid is a live process, not a zombie.
func processRunning(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	return i > 0 && i+2 < len(s) && s[i+2] != 'Z' && s[i+2] != 'X'
}

// escapees is shell text that leaves two processes outside the job's process
// group, each writing its pid into dir: a setsid child of the shell, and one
// whose parent exits at once.
func escapees(dir string) string {
	one := func(f string) string {
		return fmt.Sprintf(`setsid sh -c 'echo $$ > %s; exec sleep 60' </dev/null >/dev/null 2>&1`, filepath.Join(dir, f))
	}
	wait := fmt.Sprintf(`while [ ! -s %s ] || [ ! -s %s ]; do sleep 0.05; done; `, filepath.Join(dir, "child"), filepath.Join(dir, "orphan"))
	return one("child") + " & ( " + one("orphan") + " & ); " + wait
}

func assertDead(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{"child", "orphan"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		pid, perr := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || perr != nil {
			t.Fatalf("%s never started: %v %v", name, err, perr)
		}
		for i := 0; processRunning(pid) && i < 100; i++ {
			time.Sleep(20 * time.Millisecond)
		}
		if processRunning(pid) {
			t.Errorf("%s (pid %d) outlived the job", name, pid)
			if p, err := os.FindProcess(pid); err == nil {
				_ = p.Kill()
			}
		}
	}
}

func TestJobLeavesNoProcess(t *testing.T) {
	ends := map[string]struct {
		then string
		// cancel stops the job once the processes are there.
		cancel bool
		// needsCgroup marks a way out that only a cgroup closes.
		needsCgroup bool
	}{
		"job end":             {then: "true"},
		"timeout or cancel":   {then: "sleep 60", cancel: true},
		"executor stopped":    {then: "kill -STOP $PPID; sleep 60", cancel: true},
		"executor was killed": {then: "kill -KILL $PPID", needsCgroup: true},
	}
	for _, cgroups := range []bool{true, false} {
		for name, end := range ends {
			if end.needsCgroup && !cgroups {
				continue
			}
			t.Run(fmt.Sprintf("%s, cgroups=%v", name, cgroups), func(t *testing.T) {
				defer func(v bool) { useCgroups = v }(useCgroups)
				useCgroups = cgroups
				if end.needsCgroup {
					requireCgroup(t)
				}
				dir := t.TempDir()
				with, err := json.Marshal(map[string]any{"command": escapees(dir) + end.then})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				if end.cancel {
					go func() {
						for ctx.Err() == nil {
							if b, _ := os.ReadFile(filepath.Join(dir, "orphan")); len(b) > 0 {
								break
							}
							time.Sleep(20 * time.Millisecond)
						}
						time.Sleep(200 * time.Millisecond)
						cancel()
					}()
				}
				resp, err := SelfExecutor(ctx, actions.Request{Action: "shell", With: with, Job: actions.Job{Dir: dir}})
				t.Logf("exit=%d error=%q executor=%v", resp.ExitCode, resp.Error, err)
				assertDead(t, dir)
			})
		}
	}
}
