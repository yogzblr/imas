package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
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

// shellJob writes a shell job spec. The command differs per platform.
func shellJob(e *Env, name, unixCmd, winCmd string, timeout int) string {
	cmd := unixCmd
	if runtime.GOOS == "windows" {
		cmd = winCmd
	}
	spec := "type: action\ntimeout_seconds: " + strconv.Itoa(timeout) + "\npayload:\n  action: shell\n  with:\n    command: " + quoteYAML(cmd) + "\n"
	return e.Write(name+".yaml", spec)
}

func quoteYAML(s string) string {
	b, _ := json.Marshal(s) // JSON strings are YAML strings
	return string(b)
}

func jobDirs(t *testing.T, e *Env) []string {
	t.Helper()
	entries, err := os.ReadDir(e.Path(filepath.Join("state", "jobs")))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range entries {
		names = append(names, x.Name())
	}
	return names
}

func readPID(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.Trim(string(data), "\xef\xbb\xbf\xff\xfe \r\n\x00"))
	if err != nil {
		t.Fatalf("pid file %q: %v", data, err)
	}
	return pid
}

// The child, and everything a job starts, gets a minimal environment: the
// agent's own variables do not pass through, and temporary files go to the
// job's directory.
func TestAChildEnvironmentIsMinimal(t *testing.T) {
	// Build first: New runs "go build", which may need to download modules and
	// cannot do that through the broken proxy set below.
	e := New(t)
	t.Setenv("IMAS_LEAK_TEST", "hunter2")
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	spec := shellJob(e, "env", "env", `Get-ChildItem Env: | ForEach-Object { $_.Name + '=' + $_.Value }`, 30)
	record, _ := e.Job("-spec", spec)
	res, _ := e.Deliver(record)
	if res == nil || res.Status != "succeeded" {
		t.Fatalf("%+v", res)
	}
	got := map[string]string{}
	for _, line := range strings.Split(res.Body.Stdout, "\n") {
		if k, v, ok := strings.Cut(strings.TrimRight(line, "\r"), "="); ok {
			got[strings.ToUpper(k)] = v
		}
	}
	for _, k := range []string{"IMAS_LEAK_TEST", "HTTPS_PROXY"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s reached the job", k)
		}
	}
	// Only these may exist: ours, and what the shell itself adds.
	allowed := map[string]bool{}
	for _, k := range strings.Fields("PATH LANG HOME TMPDIR TMP TEMP PWD SHLVL _ OLDPWD " +
		"SYSTEMROOT WINDIR COMSPEC PATHEXT SYSTEMDRIVE PROGRAMFILES PROGRAMFILES(X86) PROGRAMW6432 PROGRAMDATA " +
		"ALLUSERSPROFILE PROCESSOR_ARCHITECTURE NUMBER_OF_PROCESSORS OS USERPROFILE APPDATA LOCALAPPDATA PSMODULEPATH PSMODULEANALYSISCACHEPATH") {
		allowed[k] = true
	}
	for k := range got {
		if !allowed[k] {
			t.Errorf("unexpected variable %s", k)
		}
	}
	jobs := e.Path(filepath.Join("state", "jobs"))
	// A module cache in the job directory makes every PowerShell job rebuild
	// it, which outlasted TestACheck3Timeout.
	if runtime.GOOS == "windows" {
		if c := got["PSMODULEANALYSISCACHEPATH"]; c == "" || strings.HasPrefix(c, jobs) {
			t.Errorf("PSModuleAnalysisCachePath=%q is not a cache that outlives the job", c)
		}
	}
	for _, k := range []string{"TMP", "TEMP"} {
		if !strings.HasPrefix(got[k], jobs) {
			t.Errorf("%s=%q is not in the job directory %s", k, got[k], jobs)
		}
	}
	if len(jobDirs(t, e)) != 0 {
		t.Errorf("job directory left behind: %v", jobDirs(t, e))
	}
}

// Check 3 (timeout): the output so far comes back, and neither a grandchild
// nor the job directory is left.
func TestACheck3Timeout(t *testing.T) {
	e := New(t)
	pidFile := e.Path("pid")
	// PowerShell can take seconds to start on a busy runner; the job must get
	// as far as its first output before the timeout.
	timeout := 2
	if runtime.GOOS == "windows" {
		timeout = 25
	}
	spec := shellJob(e, "slow",
		"echo partial; sleep 60 & echo $! > '"+pidFile+"'; wait",
		"Write-Output partial; $p = Start-Process -FilePath ping -ArgumentList '-n','60','127.0.0.1' -PassThru -WindowStyle Hidden; Set-Content -Path '"+pidFile+"' -Value $p.Id; Wait-Process -Id $p.Id", timeout)
	record, _ := e.Job("-spec", spec)
	res, _ := e.Deliver(record)
	if res == nil || res.Status != "timed_out" || !strings.Contains(res.Body.Stdout, "partial") {
		t.Fatalf("%+v", res)
	}
	WaitGone(t, readPID(t, pidFile))
	if d := jobDirs(t, e); len(d) != 0 {
		t.Fatalf("job directory left behind: %v", d)
	}
}

// syncBuf is a buffer that the process writes while the test reads it.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// serve is a running "agent serve".
type serve struct {
	t      *testing.T
	e      *Env
	cmd    *exec.Cmd
	log    syncBuf
	inbox  string
	outbox string
}

func startServe(t *testing.T, e *Env) *serve {
	t.Helper()
	s := &serve{t: t, e: e, inbox: e.Path(filepath.Join("state", "inbox")), outbox: e.Path(filepath.Join("state", "outbox"))}
	s.cmd = exec.Command(e.Agent, "serve", "-config", e.Path("agent.json"))
	s.cmd.Dir = e.Dir
	s.cmd.Stderr = &s.log
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.stop)
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(e.Path(filepath.Join("state", "health.json"))); err == nil {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent serve did not start: %s", s.log.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (s *serve) stop() {
	if s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		_ = s.cmd.Wait()
		s.cmd.Process = nil
	}
}

// submit drops a record into the inbox, complete, under the given name.
func (s *serve) submit(name, record string) {
	s.t.Helper()
	data, err := os.ReadFile(record)
	if err != nil {
		s.t.Fatal(err)
	}
	tmp := filepath.Join(s.inbox, "."+name)
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		s.t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(s.inbox, name)); err != nil {
		s.t.Fatal(err)
	}
}

// result waits for the result of a submitted job and decodes it.
func (s *serve) result(name string) *Result {
	s.t.Helper()
	path := filepath.Join(s.outbox, name)
	for deadline := time.Now().Add(60 * time.Second); ; {
		if _, err := os.Stat(path); err == nil {
			break
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("no result for %s: %s", name, s.log.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	res := new(Result)
	if err := json.Unmarshal([]byte(s.e.MustRun(s.e.Ctl, "result", "-in", path)), res); err != nil {
		s.t.Fatal(err)
	}
	return res
}

// Checks 1 and 3 (cancel): a cancel job on the control lane stops the running
// job, which reports cancelled; the cancel reports succeeded. A cancel for a
// job that is not running fails with not_running. Nothing is left behind.
func TestACheck3Cancel(t *testing.T) {
	e := New(t)
	s := startServe(t, e)
	pidFile := e.Path("pid")
	spec := shellJob(e, "long",
		"echo started; sleep 120 & echo $! > '"+pidFile+"'; wait",
		"Write-Output started; $p = Start-Process -FilePath ping -ArgumentList '-n','120','127.0.0.1' -PassThru -WindowStyle Hidden; Set-Content -Path '"+pidFile+"' -Value $p.Id; Wait-Process -Id $p.Id", 300)
	record, jobID := e.Job("-spec", spec)
	s.submit("long.json", record)
	for deadline := time.Now().Add(30 * time.Second); ; {
		if _, err := os.Stat(pidFile); err == nil {
			if data, _ := os.ReadFile(pidFile); len(bytes.TrimSpace(data)) > 0 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the job did not start: %s", s.log.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	cancelSpec := e.Write("cancel.yaml", "type: cancel\ntarget: {job_id: "+jobID+", attempt: 1}\npayload: {}\n")
	cancelRec, _ := e.Job("-spec", cancelSpec)
	s.submit("cancel.json", cancelRec)
	cancel := s.result("cancel.json")
	if cancel.Status != "succeeded" || cancel.Type != "cancel" {
		t.Fatalf("cancel: %+v", cancel)
	}
	long := s.result("long.json")
	if long.Status != "cancelled" || !strings.Contains(long.Body.Stdout, "started") {
		t.Fatalf("target: %+v", long)
	}
	WaitGone(t, readPID(t, pidFile))
	if d := jobDirs(t, e); len(d) != 0 {
		t.Fatalf("job directory left behind: %v", d)
	}

	// The job has ended: a second cancel finds nothing to stop.
	again := e.Write("cancel2.yaml", "type: cancel\ntarget: {job_id: "+jobID+", attempt: 1}\npayload: {}\n")
	rec, _ := e.Job("-spec", again)
	s.submit("cancel2.json", rec)
	res := s.result("cancel2.json")
	if res.Status != "failed" || res.Reason == nil || *res.Reason != "not_running" {
		t.Fatalf("%+v", res)
	}
}

// A tampered record put in the inbox produces no result and is removed; a good
// one next to it still runs.
func TestAServeDropsBadRecords(t *testing.T) {
	e := New(t)
	s := startServe(t, e)
	spec, path := marker(e, "served")
	good, _ := e.Job("-spec", spec)
	bad, _ := e.Job("-spec", spec, "-fault", "tampered")
	s.submit("bad.json", bad)
	s.submit("good.json", good)
	res := s.result("good.json")
	ran(t, res, path)
	if _, err := os.Stat(filepath.Join(s.outbox, "bad.json")); err == nil {
		t.Fatal("a tampered job produced a result")
	}
	if _, err := os.Stat(filepath.Join(s.inbox, "bad.json")); err == nil {
		t.Fatal("a refused file stayed in the inbox")
	}
	if !strings.Contains(s.log.String(), "refused") {
		t.Fatalf("no refusal logged: %s", s.log.String())
	}
}

// Check 10: install, start, stop and uninstall the real service. It needs
// root (Linux, systemd) or an Administrator (Windows), so it runs only where
// IMAS_TEST_SERVICE is set: .github/workflows/v2-A.yml does that.
func TestACheck10Service(t *testing.T) {
	if os.Getenv("IMAS_TEST_SERVICE") == "" {
		t.Skip("set IMAS_TEST_SERVICE=1 as root or Administrator to install a real service")
	}
	e := New(t)
	name := "imas-e2e-" + strconv.Itoa(os.Getpid())
	var cfg map[string]json.RawMessage
	data, err := os.ReadFile(e.Path("agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["service_name"], _ = json.Marshal(name)
	data, _ = json.Marshal(cfg)
	if err := os.WriteFile(e.Path("agent.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	ctl := func(verb string) string {
		out, errOut, err := e.Run(e.Agent, "service", verb, "-config", e.Path("agent.json"))
		if err != nil {
			why, _ := os.ReadFile(e.Path("agent.json") + ".err") // TEMPORARY
			for _, p := range []string{filepath.Dir(e.Dir), e.Dir, e.Path("agent.json"), e.Path("agent.key")} {
				acl, _ := exec.Command("icacls", p).CombinedOutput()
				owner, _ := exec.Command("powershell", "-NoProfile", "-Command", "(Get-Acl -LiteralPath '"+p+"').Owner").CombinedOutput()
				t.Logf("%s owner %s%s", p, owner, acl)
			}
			t.Fatalf("service %s: %v: %s%s: %s", verb, err, out, errOut, why)
		}
		return strings.TrimSpace(out)
	}
	status := func(want string) {
		t.Helper()
		if got := ctl("status"); got != want {
			t.Fatalf("status %q, want %q", got, want)
		}
	}
	status("not_installed")
	ctl("install")
	t.Cleanup(func() { _, _, _ = e.Run(e.Agent, "service", "uninstall", "-config", e.Path("agent.json")) })
	status("stopped")
	ctl("start")
	status("running")
	health := e.Path(filepath.Join("state", "health.json"))
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, err := os.Stat(health); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the service wrote no health record")
		}
	}
	// It runs a job from its inbox.
	spec, path := marker(e, "service")
	record, _ := e.Job("-spec", spec)
	data, _ = os.ReadFile(record)
	inbox := e.Path(filepath.Join("state", "inbox"))
	if err := os.WriteFile(filepath.Join(inbox, ".j"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(inbox, ".j"), filepath.Join(inbox, "j.json")); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(e.Path("state"), "outbox", "j.json")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the service did not run the job")
		}
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	ctl("stop")
	status("stopped")
	ctl("uninstall")
	status("not_installed")
}
