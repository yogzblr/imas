// Stream I end-to-end: the sync loop of the real "agent serve" against jobctl
// serve-sync, over mTLS, with stand-in collector commands, on Linux and Windows.
package e2e

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// syncServer runs "jobctl serve-sync" on set.json and records each request.
type syncServer struct {
	address, requests string
}

func startSync(t *testing.T, e *Env) syncServer {
	t.Helper()
	s := syncServer{requests: e.Path("requests.jsonl")}
	ready := e.Path("sync-address")
	cmd := exec.Command(e.Ctl, "serve-sync", "-backend", e.Path("backend.json"), "-set", e.Path("set.json"),
		"-addr", "127.0.0.1:0", "-ready-file", ready, "-log", s.requests)
	var log syncBuf
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	waitFor(t, "serve-sync", 30*time.Second, func() bool {
		data, err := os.ReadFile(ready)
		s.address = strings.TrimSpace(string(data))
		return err == nil && s.address != ""
	})
	return s
}

// polls waits for n more requests, so the agent has seen the current set.
func (s syncServer) polls(t *testing.T, n int) {
	t.Helper()
	count := func() int {
		data, _ := os.ReadFile(s.requests)
		return bytes.Count(data, []byte("\n"))
	}
	want := count() + n
	waitFor(t, "the agent to poll", 2*time.Minute, func() bool { return count() >= want })
}

// configure points agent.json at the server with one collector.
func configure(t *testing.T, e *Env, s syncServer, collector map[string]any) {
	t.Helper()
	data, err := os.ReadFile(e.Path("agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct{ Sync map[string]any }
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Sync["url"] = "https://" + s.address
	cfg.Sync["poll_seconds"] = 1
	editJSON(t, e.Path("agent.json"), map[string]any{"sync": cfg.Sync, "collectors": map[string]any{"alloy": collector}})
}

// Checks 6 and 8 through the real agent: a good set applies; a set with a bad
// signature, a missing or extra file, an old counter, or a wrong key, group,
// tenant or date applies nothing; a set the collector refuses leaves the last
// good one. Jobs run meanwhile.
func TestIConfigSync(t *testing.T) {
	e := New(t)
	configDir := e.Path("collector")
	ok := []string{"/bin/true"}
	// Fails when any file of the set says BAD.
	validate := []string{"/bin/sh", "-c", "! grep -r BAD '{dir}'"}
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		ok = []string{root + `\System32\cmd.exe`, "/c", "exit 0"}
		validate = []string{root + `\System32\WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-NonInteractive", "-Command",
			`if (Select-String -Path '{dir}\*' -Pattern BAD -CaseSensitive -Quiet) { exit 1 }`}
	}
	set := func(content string, counter string, extra ...string) {
		t.Helper()
		dir := e.Path("files-" + counter)
		if err := os.MkdirAll(filepath.Join(dir, "alloy"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "alloy", "010-a.alloy"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"config", "-backend", e.Path("backend.json"), "-dir", dir,
			"-counter", counter, "-version", counter, "-out", e.Path("set.tmp")}
		e.MustRun(e.Ctl, append(args, extra...)...)
		// The server reads the file on every request: replace it whole.
		waitFor(t, "set.json to be replaced", 10*time.Second, func() bool {
			return os.Rename(e.Path("set.tmp"), e.Path("set.json")) == nil
		})
	}
	applied := func() string {
		data, _ := os.ReadFile(filepath.Join(configDir, "010-a.alloy"))
		return string(data)
	}

	set("// one\n", "5")
	srv := startSync(t, e)
	configure(t, e, srv, map[string]any{
		"config_dir": configDir,
		"validate":   map[string]any{"command": validate},
		"reload":     map[string]any{"command": ok},
		"health":     map[string]any{"command": ok},
	})
	s := startServe(t, e)
	waitFor(t, "the first set", 2*time.Minute, func() bool { return applied() == "// one\n" })
	good, err := os.ReadFile(e.Path("set.json"))
	if err != nil {
		t.Fatal(err)
	}
	// restore serves the applied set again, which also ends any back-off.
	restore := func() {
		t.Helper()
		e.Write("set.json", string(good))
		srv.polls(t, 1)
	}

	for i, fault := range []string{"bad-signature", "missing-file", "extra-file", "old-counter", "unknown-key", "wrong-group", "wrong-tenant", "expired"} {
		set("// "+fault+"\n", "6", "-fault", fault)
		srv.polls(t, 2)
		if got := applied(); got != "// one\n" {
			t.Fatalf("%s: the set was applied: %q", fault, got)
		}
		// A job runs while the sync loop is refusing sets.
		if i == 0 {
			spec, path := marker(e, "during-sync")
			record, _ := e.Job("-spec", spec)
			s.submit("j.json", record)
			ran(t, s.result("j.json"), path)
		}
		restore()
	}

	set("// BAD\n", "7")
	srv.polls(t, 3)
	if got := applied(); got != "// one\n" {
		t.Fatalf("a set the collector refuses was left in place: %q", got)
	}

	// The loop is still alive: a later good set applies.
	set("// two\n", "8")
	waitFor(t, "the next good set", 2*time.Minute, func() bool { return applied() == "// two\n" })
}
