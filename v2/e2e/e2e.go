// Package e2e holds the helpers of the end-to-end tests, which build the real
// binaries, create every payload with jobctl and run on Linux and Windows.
// Each stream adds <stream>_*_test.go files.
package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Env is one test agent: its keys and state live in Dir.
type Env struct {
	t                  testing.TB
	Dir                string
	Agent, Ctl, Update string // binary paths
	n                  int
}

// Result is what "jobctl result" prints.
type Result struct {
	JobID     string  `json:"job_id"`
	Type      string  `json:"type"`
	Status    string  `json:"status"`
	Reason    *string `json:"reason"`
	ExitCode  int     `json:"exit_code"`
	Truncated bool    `json:"truncated"`
	Body      struct {
		Stdout string          `json:"stdout"`
		Stderr string          `json:"stderr"`
		Error  string          `json:"error"`
		Output json.RawMessage `json:"output"`
	} `json:"body"`
}

// Exe adds the platform's executable suffix.
func Exe(path string) string {
	if runtime.GOOS == "windows" {
		return path + ".exe"
	}
	return path
}

// binaries builds the three programs once for the whole test run; linking them
// for every test costs more than the tests. RemoveBinaries deletes them.
var binaries = sync.OnceValues(func() (string, error) {
	// IMAS_E2E_BIN names a directory of ready built agent, jobctl and updater,
	// for a test binary that runs where there is no Go toolchain (as
	// LocalSystem, for run_as on Windows). It is never removed.
	if dir := os.Getenv("IMAS_E2E_BIN"); dir != "" {
		return dir, nil
	}
	dir, err := os.MkdirTemp("", "imas-e2e-bin-")
	if err != nil {
		return "", err
	}
	binDir = dir
	for _, name := range []string{"agent", "jobctl", "updater"} {
		if msg, err := exec.Command("go", "build", "-o", Exe(filepath.Join(dir, name)), "../cmd/"+name).CombinedOutput(); err != nil {
			return "", fmt.Errorf("build %s: %v: %s", name, err, msg)
		}
	}
	return dir, nil
})

var binDir string

// RemoveBinaries deletes what New built. Call it from TestMain.
func RemoveBinaries() {
	if binDir != "" {
		_ = os.RemoveAll(binDir)
	}
}

// New builds the binaries, if no earlier test has, and runs "jobctl init" with
// any extra flags. The binaries are shared: a test must not change them.
func New(t testing.TB, initArgs ...string) *Env {
	t.Helper()
	bin, err := binaries()
	if err != nil {
		t.Fatal(err)
	}
	e := &Env{t: t, Dir: t.TempDir()}
	e.Agent, e.Ctl, e.Update = Exe(filepath.Join(bin, "agent")), Exe(filepath.Join(bin, "jobctl")), Exe(filepath.Join(bin, "updater"))
	e.MustRun(e.Ctl, append([]string{"init", "-dir", e.Dir}, initArgs...)...)
	return e
}

// Path is a file in the environment's directory.
func (e *Env) Path(name string) string { return filepath.Join(e.Dir, name) }

// Run runs a binary in Dir and returns its standard output and error.
func (e *Env) Run(bin string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.Command(bin, args...)
	cmd.Dir = e.Dir
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.WaitDelay = time.Minute
	err = cmd.Run()
	return out.String(), errOut.String(), err
}

// MustRun is Run for a command that has to work.
func (e *Env) MustRun(bin string, args ...string) string {
	e.t.Helper()
	out, errOut, err := e.Run(bin, args...)
	if err != nil {
		e.t.Fatalf("%s %v: %v: %s%s", filepath.Base(bin), args, err, out, errOut)
	}
	return out
}

// Write puts a file into Dir and returns its path.
func (e *Env) Write(name, content string) string {
	e.t.Helper()
	p := e.Path(name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return p
}

// Job writes a job record with "jobctl job" and the given flags, for example
// "-spec", file or "-fault", "expired".
func (e *Env) Job(args ...string) (record, jobID string) {
	e.t.Helper()
	e.n++
	record = e.Path("job-" + strconv.Itoa(e.n) + ".json")
	out := e.MustRun(e.Ctl, append([]string{"job", "-out", record}, args...)...)
	return record, strings.TrimSpace(out)
}

// Deliver runs a record on the agent. A nil result means the agent refused it;
// log is what the agent wrote to standard error.
func (e *Env) Deliver(record string) (res *Result, log string) {
	e.t.Helper()
	e.n++
	out := e.Path("result-" + strconv.Itoa(e.n) + ".json")
	_, log, err := e.Run(e.Agent, "run", "-config", e.Path("agent.json"), "-job", record, "-result", out)
	if err != nil {
		if _, statErr := os.Stat(out); statErr == nil {
			e.t.Fatalf("agent failed but left a result: %v: %s", err, log)
		}
		return nil, log
	}
	res = new(Result)
	if err := json.Unmarshal([]byte(e.MustRun(e.Ctl, "result", "-in", out)), res); err != nil {
		e.t.Fatal(err)
	}
	return res, log
}

// WaitGone fails the test if the process is still running after 10 seconds.
func WaitGone(t testing.TB, pid int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); processRunning(pid); {
		if time.Now().After(deadline) {
			t.Fatalf("process %d is still running", pid)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
