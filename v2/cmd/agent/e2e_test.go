//go:build !windows

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestEndToEnd builds both binaries and runs jobs through them, including one
// that times out and must leave no process behind.
func TestEndToEnd(t *testing.T) {
	dir := t.TempDir()
	build := func(name string) string {
		bin := filepath.Join(dir, name)
		if out, err := exec.Command("go", "build", "-o", bin, "../"+name).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return bin
	}
	agentBin, ctl := build("agent"), build("jobctl")
	do := func(bin string, args ...string) []byte {
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v: %s", bin, args, err, out)
		}
		return out
	}
	do(ctl, "init")
	job := func(n int, command, timeout string) (status, stdout string) {
		j, r := strconv.Itoa(n)+".job", strconv.Itoa(n)+".result"
		do(ctl, "job", "-command", command, "-timeout", timeout, "-out", j)
		do(agentBin, "run", "-job", j, "-result", r)
		var v struct {
			Status string
			Body   struct{ Stdout string }
		}
		if err := json.Unmarshal(do(ctl, "result", "-in", r), &v); err != nil {
			t.Fatal(err)
		}
		return v.Status, v.Body.Stdout
	}

	if s, out := job(1, "echo hello", "30"); s != "succeeded" || out != "hello\n" {
		t.Fatalf("status=%s out=%q", s, out)
	}

	pidFile := filepath.Join(dir, "pid")
	if s, _ := job(2, "sleep 30 & echo $! > "+pidFile+"; wait", "1"); s != "timed_out" {
		t.Fatalf("status=%s", s)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		// Gone, or a zombie waiting to be reaped.
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if syscall.Kill(pid, 0) != nil || (err == nil && strings.Contains(string(stat), ") Z ")) {
			break
		}
		if i > 50 {
			t.Fatalf("process %d survived the timeout", pid)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
