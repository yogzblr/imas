// Stream I end-to-end: the updater against the real agent, run by the real
// service manager. Like check 10 it needs root (Linux, systemd) or an
// Administrator (Windows), so it runs only where IMAS_TEST_SERVICE is set.
package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

type installed struct {
	t     *testing.T
	e     *Env
	agent string // the path the service runs and the updater replaces
}

// editJSON changes top-level fields of a JSON file.
func editJSON(t *testing.T, path string, fields map[string]any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	for k, v := range fields {
		cfg[k] = v
	}
	if data, err = json.Marshal(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, what string, timeout time.Duration, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(timeout); !ok(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// install puts version 1.0.0 in place and starts it as a service.
func install(t *testing.T, e *Env, agentFields map[string]any) *installed {
	t.Helper()
	name := "imas-i-" + strconv.Itoa(os.Getpid())
	fields := map[string]any{"service_name": name}
	for k, v := range agentFields {
		fields[k] = v
	}
	editJSON(t, e.Path("agent.json"), fields)
	editJSON(t, e.Path("updater.json"), map[string]any{"service_name": name, "stable_period_seconds": 5})
	i := &installed{t: t, e: e, agent: e.Path("bin/" + Exe("agent"))}
	copyExe(t, buildVersioned(t, "1.0.0"), i.agent)
	i.service("install")
	t.Cleanup(func() {
		_, _, _ = e.Run(i.agent, "service", "stop", "-config", e.Path("agent.json"))
		_, _, _ = e.Run(i.agent, "service", "uninstall", "-config", e.Path("agent.json"))
	})
	i.service("start")
	i.waitVersion("1.0.0")
	return i
}

// service drives the service with the test's own build of the agent, since the
// installed file may be a stand-in that cannot.
func (i *installed) service(verb string) string {
	i.t.Helper()
	bin := i.agent
	if verb != "install" {
		bin = i.e.Agent
	}
	return strings.TrimSpace(i.e.MustRun(bin, "service", verb, "-config", i.e.Path("agent.json")))
}

func (i *installed) waitVersion(version string) {
	i.t.Helper()
	waitFor(i.t, "a health record of "+version, time.Minute, func() bool {
		var h struct{ Version string }
		data, err := os.ReadFile(i.e.Path("state/health.json"))
		return err == nil && json.Unmarshal(data, &h) == nil && h.Version == version
	})
}

// update signs an update to the given binary.
func (i *installed) update(version, binary string) string {
	i.t.Helper()
	out := i.e.Path("update-" + version + ".json")
	i.e.MustRun(i.e.Ctl, "update", "-backend", i.e.Path("backend.json"), "-version", version,
		"-binary", binary, "-repo", i.e.Path("repo"), "-out", out)
	return out
}

func (i *installed) apply(record string, extra ...string) (string, error) {
	args := append([]string{"apply", "-config", i.e.Path("updater.json"), "-update", record}, extra...)
	_, log, err := i.e.Run(i.e.Update, args...)
	return log, err
}

// swapped is when the installed agent file was written.
func (i *installed) swapped() time.Time {
	i.t.Helper()
	info, err := os.Stat(i.agent)
	if err != nil {
		i.t.Fatal(err)
	}
	return info.ModTime()
}

func (i *installed) wantVersion(version string) {
	i.t.Helper()
	if got := strings.TrimSpace(i.e.MustRun(i.agent, "version")); got != version {
		i.t.Fatalf("installed agent is %s, want %s", got, version)
	}
}

func finishedBefore(t *testing.T, marker string, swap time.Time) {
	t.Helper()
	info, err := os.Stat(marker)
	if err != nil {
		t.Fatalf("it did not finish: %v", err)
	}
	if info.ModTime().After(swap) {
		t.Fatalf("the agent was replaced at %s, before the work ended at %s", swap, info.ModTime())
	}
}

func needService(t *testing.T) {
	if os.Getenv("IMAS_TEST_SERVICE") == "" {
		t.Skip("set IMAS_TEST_SERVICE=1 as root or Administrator to install a real service")
	}
}

// Check 9: a good update waits for the running job, then swaps the agent.
func TestICheck9UpdateWaitsForAJob(t *testing.T) {
	needService(t)
	e := New(t)
	i := install(t, e, nil)
	started, ended := e.Path("job-started"), e.Path("job-ended")
	spec := shellJob(e, "long",
		"touch '"+started+"'; sleep 15; touch '"+ended+"'",
		"Set-Content -Path '"+started+"' -Value 1; Start-Sleep -Seconds 15; Set-Content -Path '"+ended+"' -Value 1", 120)
	record, _ := e.Job("-spec", spec)
	update := i.update("1.1.0", buildVersioned(t, "1.1.0"))
	s := &serve{t: t, e: e, inbox: e.Path("state/inbox"), outbox: e.Path("state/outbox")}
	s.submit("long.json", record)
	waitFor(t, "the job to start", time.Minute, func() bool { return exists(started) })

	if log, err := i.apply(update); err != nil {
		t.Fatalf("apply: %v: %s", err, log)
	}
	if res := s.result("long.json"); res.Status != "succeeded" {
		t.Fatalf("the job: %+v", res)
	}
	finishedBefore(t, ended, i.swapped())
	i.wantVersion("1.1.0")
	i.waitVersion("1.1.0")
	if got := i.service("status"); got != "running" {
		t.Fatalf("service is %s", got)
	}
}

// Checks 1 and 9: the service's sync loop applies a set from jobctl
// serve-sync, and an update waits for that apply to end.
func TestICheck9UpdateWaitsForAConfigApply(t *testing.T) {
	needService(t)
	e := New(t)
	started, ended := e.Path("apply-started"), e.Path("apply-ended")
	var slow, ok []string
	if runtime.GOOS == "windows" {
		ps := os.Getenv("SystemRoot") + `\System32\WindowsPowerShell\v1.0\powershell.exe`
		slow = []string{ps, "-NoProfile", "-NonInteractive", "-Command",
			"Set-Content -Path '" + started + "' -Value 1; Start-Sleep -Seconds 15; Set-Content -Path '" + ended + "' -Value 1"}
		ok = []string{os.Getenv("SystemRoot") + `\System32\cmd.exe`, "/c", "exit 0"}
	} else {
		slow = []string{"/bin/sh", "-c", "touch '" + started + "'; sleep 15; touch '" + ended + "'"}
		ok = []string{"/bin/true"}
	}

	files := e.Path("files/alloy")
	if err := os.MkdirAll(files, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(files, "010-self.alloy"), []byte("// e2e\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.MustRun(e.Ctl, "config", "-backend", e.Path("backend.json"), "-dir", e.Path("files"), "-out", e.Path("set.json"))
	ready := e.Path("sync-address")
	server := exec.Command(e.Ctl, "serve-sync", "-backend", e.Path("backend.json"), "-set", e.Path("set.json"),
		"-addr", "127.0.0.1:0", "-ready-file", ready)
	var serverLog syncBuf
	server.Stdout, server.Stderr = &serverLog, &serverLog
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Process.Kill(); _ = server.Wait() })
	var address string
	waitFor(t, "serve-sync", 30*time.Second, func() bool {
		data, err := os.ReadFile(ready)
		address = strings.TrimSpace(string(data))
		return err == nil && address != ""
	})

	var cfg struct{ Sync map[string]any }
	data, err := os.ReadFile(e.Path("agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Sync["url"] = "https://" + address
	cfg.Sync["poll_seconds"] = 2
	configDir := e.Path("collector")
	i := install(t, e, map[string]any{
		"sync": cfg.Sync,
		"collectors": map[string]any{"alloy": map[string]any{
			"config_dir": configDir,
			"validate":   map[string]any{"command": slow},
			"reload":     map[string]any{"command": ok},
			"health":     map[string]any{"command": ok},
		}},
	})
	update := i.update("1.1.0", buildVersioned(t, "1.1.0"))
	waitFor(t, "the apply to start", 2*time.Minute, func() bool { return exists(started) })

	if log, err := i.apply(update); err != nil {
		t.Fatalf("apply: %v: %s", err, log)
	}
	finishedBefore(t, ended, i.swapped())
	i.wantVersion("1.1.0")
	i.waitVersion("1.1.0")
	got, err := os.ReadFile(filepath.Join(configDir, "010-self.alloy"))
	if err != nil || string(got) != "// e2e\n" {
		t.Fatalf("the set was not applied: %q %v (server: %s)", got, err, serverLog.String())
	}
}

// brokenAgent passes "version" and "selftest" and then cannot serve.
func brokenAgent(t *testing.T, version string) string {
	t.Helper()
	out := Exe(filepath.Join(t.TempDir(), "agent"))
	cmd := exec.Command("go", "build", "-ldflags", "-X main.version="+version, "-o", out, "../internal/updater/testdata/fakeagent")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fakeagent: %v: %s", err, msg)
	}
	return out
}

// Check 9: an agent that does not come up is rolled back, and so is an update
// whose updater is killed while it waits for that agent.
func TestICheck9Rollback(t *testing.T) {
	needService(t)
	e := New(t)
	i := install(t, e, nil)
	update := i.update("1.2.0", brokenAgent(t, "1.2.0"))
	back := func() {
		t.Helper()
		i.wantVersion("1.0.0")
		if got := i.service("status"); got != "running" {
			t.Fatalf("service is %s", got)
		}
		if exists(e.Path("updater-state/journal.json")) {
			t.Fatal("a journal is left")
		}
	}

	log, err := i.apply(update, "-health-timeout", "15s")
	if err == nil || !strings.Contains(log, "is back") {
		t.Fatalf("apply: %v: %s", err, log)
	}
	back()

	// The release that was rolled back is not applied again.
	if log, err := i.apply(update, "-health-timeout", "15s"); err == nil || !strings.Contains(log, "rolled back") {
		t.Fatalf("the rolled-back release again: %v: %s", err, log)
	}
	back()

	// Kill the updater once the next broken agent is in place.
	update = i.update("1.2.1", brokenAgent(t, "1.2.1"))
	cmd := exec.Command(e.Update, "apply", "-config", e.Path("updater.json"), "-update", update)
	cmd.Dir = e.Dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the journal to reach starting", time.Minute, func() bool {
		data, err := os.ReadFile(e.Path("updater-state/journal.json"))
		return err == nil && strings.Contains(string(data), `"starting"`)
	})
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if _, log, err := e.Run(e.Update, "recover", "-config", e.Path("updater.json")); err != nil {
		t.Fatalf("recover: %v: %s", err, log)
	}
	back()
}
