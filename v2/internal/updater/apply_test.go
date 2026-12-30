package updater

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/lock"
	"github.com/yogzblr/imas/v2/internal/service"
)

// untouched asserts the update changed nothing: the agent file, the service and
// the journal.
func (e *env) untouched(t *testing.T, wantVersion string) {
	t.Helper()
	if v := e.installed(); v != wantVersion {
		t.Errorf("installed version is %s, want %s", v, wantVersion)
	}
	if len(e.svc.calls()) != 0 {
		t.Errorf("the service was touched: %v", e.svc.calls())
	}
	if _, err := os.Stat(e.u.path("journal.json")); err == nil {
		t.Error("a journal was left")
	}
	if entries, _ := os.ReadDir(e.u.path("staging")); len(entries) != 0 {
		t.Errorf("staging was not cleaned: %v", entries)
	}
}

func TestApplyUpdates(t *testing.T) {
	e := newEnv(t)
	c := e.publish("1.1.0")
	res, err := e.apply(e.record(e.manifest(c)))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Updated || res.From != "1.0.0" || res.To != "1.1.0" {
		t.Fatalf("%+v", res)
	}
	if e.installed() != "1.1.0" || sha(t, e.u.Cfg.AgentPath) != c.SHA256 {
		t.Error("the agent was not replaced")
	}
	if got := strings.Join(e.svc.calls(), ","); got != "stop,start" {
		t.Errorf("service calls: %s", got)
	}
	if _, err := os.Stat(e.u.path("journal.json")); err == nil {
		t.Error("journal left behind")
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(e.u.Cfg.AgentPath); info.Mode().Perm() != 0o755 {
			t.Errorf("mode %v", info.Mode())
		}
	}
	// The same update again is a no-op, not an error.
	e.svc.reset()
	res, err = e.apply(e.record(e.manifest(c)))
	if err != nil || res.Updated || len(e.svc.calls()) != 0 {
		t.Fatalf("second apply: %+v %v %v", res, err, e.svc.calls())
	}
}

func TestApplyRefusals(t *testing.T) {
	e := newEnv(t)
	c110 := e.publish("1.1.0")
	e.publish("0.9.0")

	badHash := c110
	badHash.SHA256 = strings.Repeat("0", 64)
	downgrade := Component{Component: "agent", Version: "0.9.0", OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: sha(t, fakeAgent(t, "0.9.0"))}
	tooOld := c110
	tooOld.MinVersion = "1.0.1"
	missing := Component{Component: "agent", Version: "1.5.0", OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: c110.SHA256}
	otherOS := c110
	otherOS.OS = "plan9"
	updaterComp := c110
	updaterComp.Component = "updater"

	ring := e.manifest(c110)
	ring.Ring = "canary"
	tenant := e.manifest(c110)
	tenant.Tenant = "other"
	group := e.manifest(c110)
	group.Group = "db"
	// A release key that is not trusted.
	untrusted := e.manifest(c110)
	untrusted.KeyID = "stranger"

	cases := map[string]Manifest{
		"bad hash":          e.manifest(badHash),
		"downgrade":         e.manifest(downgrade),
		"below min_version": e.manifest(tooOld),
		"not in repository": e.manifest(missing),
		"other platform":    e.manifest(otherOS),
		"other component":   e.manifest(updaterComp),
		"wrong ring":        ring,
		"wrong tenant":      tenant,
		"wrong group":       group,
		"unknown key":       untrusted,
		"empty":             e.manifest(),
	}
	for name, m := range cases {
		if _, err := e.apply(e.record(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
		e.untouched(t, "1.0.0")
	}
}

func TestApplyBadSignature(t *testing.T) {
	e := newEnv(t)
	c := e.publish("1.1.0")
	m := e.manifest(c)
	m.Signature = []byte("not a signature")
	rec, err := Seal(m, encKeyID, e.encPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.apply(rec); err == nil {
		t.Fatal("accepted")
	}
	e.untouched(t, "1.0.0")
}

func TestApplyFailingSelfTest(t *testing.T) {
	e := newEnv(t)
	c := e.publish("1.1.0")
	t.Setenv("FAKEAGENT_SELFTEST_FAIL", "1")
	if _, err := e.apply(e.record(e.manifest(c))); err == nil || !strings.Contains(err.Error(), "selftest") {
		t.Fatalf("err = %v", err)
	}
	e.untouched(t, "1.0.0")
}

func TestApplyStagedVersionMustMatchManifest(t *testing.T) {
	e := newEnv(t)
	c := e.publish("1.1.0")
	// The repository holds 1.2.0 under the name 1.1.0, with a matching hash.
	other := fakeAgent(t, "1.2.0")
	dst := filepath.Join(append([]string{e.repo}, repoPath(c)...)...)
	copyTo(t, other, dst)
	c.SHA256 = sha(t, other)
	if _, err := e.apply(e.record(e.manifest(c))); err == nil || !strings.Contains(err.Error(), "reports version") {
		t.Fatalf("err = %v", err)
	}
	e.untouched(t, "1.0.0")
}

func TestApplyRollsBackWhenTheNewAgentDoesNotComeUp(t *testing.T) {
	for name, set := range map[string]func(*fakeService){
		"silent":     func(s *fakeService) { s.mute = true },
		"start fail": func(s *fakeService) { s.noStart = errors.New("boom") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			c := e.publish("1.1.0")
			e.u.HealthTimeout = 600 * time.Millisecond
			// Only the first start (the new agent) misbehaves.
			set(e.svc)
			_, err := e.apply(e.record(e.manifest(c)))
			if err == nil || !strings.Contains(err.Error(), "previous agent 1.0.0 is back") {
				t.Fatalf("err = %v", err)
			}
			if e.installed() != "1.0.0" {
				t.Error("old agent not restored")
			}
			if e.svc.status != service.Running {
				t.Error("service not running again")
			}
			if _, err := os.Stat(e.u.path("journal.json")); err == nil {
				t.Error("journal left")
			}
			// The failed version is not recorded as installed: a retry may run.
			if _, err := os.Stat(e.u.path("state.json")); err == nil {
				t.Error("state recorded a failed update")
			}
		})
	}
}

func TestApplyServiceNotInstalledChangesNothing(t *testing.T) {
	e := newEnv(t)
	c := e.publish("1.1.0")
	e.svc.status = service.NotInstalled
	if _, err := e.apply(e.record(e.manifest(c))); err == nil {
		t.Fatal("accepted")
	}
	e.untouched(t, "1.0.0")
}

func TestApplyStopFailureRestartsService(t *testing.T) {
	e := newEnv(t)
	c := e.publish("1.1.0")
	e.svc.noStop = errors.New("stuck")
	if _, err := e.apply(e.record(e.manifest(c))); err == nil {
		t.Fatal("accepted")
	}
	if e.installed() != "1.0.0" {
		t.Error("agent replaced although the service did not stop")
	}
}

func TestApplyWaitsForRunningJobs(t *testing.T) {
	e := newEnv(t)
	c := e.publish("1.1.0")
	job, err := lock.Shared(context.Background(), e.u.Cfg.LockFile) // a running job
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := e.apply(e.record(e.manifest(c))); done <- err }()

	select {
	case err := <-done:
		t.Fatalf("the update did not wait for the job: %v", err)
	case <-time.After(700 * time.Millisecond):
	}
	if e.installed() != "1.0.0" || len(e.svc.calls()) != 0 {
		t.Fatal("the update acted while a job ran")
	}
	// A job that starts now queues behind the update instead of starving it.
	late := make(chan struct{})
	go func() {
		l, err := lock.Shared(context.Background(), e.u.Cfg.LockFile)
		if err == nil {
			l.Unlock()
		}
		close(late)
	}()
	job.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if e.installed() != "1.1.0" {
		t.Error("not updated after the job ended")
	}
	select {
	case <-late:
	case <-time.After(5 * time.Second):
		t.Fatal("a job queued behind the update never ran")
	}
}

func TestApplyGivesUpWaitingForJobs(t *testing.T) {
	e := newEnv(t)
	c := e.publish("1.1.0")
	e.u.LockTimeout = 300 * time.Millisecond
	job, err := lock.Shared(context.Background(), e.u.Cfg.LockFile)
	if err != nil {
		t.Fatal(err)
	}
	defer job.Unlock()
	if _, err := e.apply(e.record(e.manifest(c))); err == nil {
		t.Fatal("accepted")
	}
	e.untouched(t, "1.0.0")
}

// An updater killed after any journal phase is finished or undone by the next
// run, whichever way it died.
func TestKilledUpdaterIsRecovered(t *testing.T) {
	for _, phase := range []string{phaseStopping, phaseSwapping, phaseStarting, phaseCommitted} {
		t.Run(phase, func(t *testing.T) {
			e := newEnv(t)
			c := e.publish("1.1.0")
			e.u.crashAt = phase
			func() {
				defer func() {
					if r := recover(); r != errCrash {
						t.Fatalf("recovered %v", r)
					}
				}()
				e.apply(e.record(e.manifest(c)))
			}()
			if _, err := os.Stat(e.u.path("journal.json")); err != nil {
				t.Fatal("no journal after the crash")
			}
			e.u.crashAt = ""
			if err := e.u.Recover(context.Background()); err != nil {
				t.Fatal(err)
			}
			want := "1.0.0"
			if phase == phaseCommitted {
				want = "1.1.0"
			}
			if e.installed() != want {
				t.Errorf("after recovery: %s, want %s", e.installed(), want)
			}
			if e.svc.status != service.Running {
				t.Error("service not running after recovery")
			}
			if _, err := os.Stat(e.u.path("journal.json")); err == nil {
				t.Error("journal left after recovery")
			}
			// Recovering again does nothing.
			e.svc.reset()
			if err := e.u.Recover(context.Background()); err != nil || len(e.svc.calls()) != 0 {
				t.Errorf("second recovery: %v %v", err, e.svc.calls())
			}
			// After a rollback the update can be applied again.
			if phase != phaseCommitted {
				if _, err := e.apply(e.record(e.manifest(c))); err != nil || e.installed() != "1.1.0" {
					t.Errorf("retry: %v %s", err, e.installed())
				}
			}
		})
	}
}

func TestApplyFinishesAnEarlierUpdateFirst(t *testing.T) {
	e := newEnv(t)
	c := e.publish("1.1.0")
	e.u.crashAt = phaseSwapping
	func() {
		defer func() { recover() }()
		e.apply(e.record(e.manifest(c)))
	}()
	e.u.crashAt = ""
	// The next apply rolls the half-done one back, then does its own work.
	if _, err := e.apply(e.record(e.manifest(c))); err != nil || e.installed() != "1.1.0" {
		t.Fatalf("%v %s", err, e.installed())
	}
}

func TestDowngradeStaysRefusedAfterTheBinaryIsReplacedByHand(t *testing.T) {
	e := newEnv(t)
	if _, err := e.apply(e.record(e.manifest(e.publish("1.2.0")))); err != nil {
		t.Fatal(err)
	}
	copyTo(t, fakeAgent(t, "1.0.0"), e.u.Cfg.AgentPath) // someone put the old one back
	e.svc.reset()
	if _, err := e.apply(e.record(e.manifest(e.publish("1.1.0")))); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("err = %v", err)
	}
	if len(e.svc.calls()) != 0 {
		t.Error("service touched")
	}
}

func TestRepositoryEntryMustBeAFile(t *testing.T) {
	e := newEnv(t)
	c := e.publish("1.1.0")
	p := filepath.Join(append([]string{e.repo}, repoPath(c)...)...)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fakeAgent(t, "1.1.0"), p); err != nil {
		t.Skip("cannot make symbolic links here:", err)
	}
	if _, err := e.apply(e.record(e.manifest(c))); err == nil {
		t.Fatal("a link in the repository was followed")
	}
	e.untouched(t, "1.0.0")
}

func TestHTTPSRepository(t *testing.T) {
	e := newEnv(t)
	c := e.publish("1.1.0")
	srv := httptest.NewTLSServer(http.FileServer(http.Dir(e.repo)))
	defer srv.Close()
	caFile := filepath.Join(e.dir, "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificate(srv.Certificate().Raw); err != nil {
		t.Fatal(err)
	}
	e.u.Cfg.Repository = srv.URL + "/"

	// Without the CA the server is not trusted.
	if _, err := e.apply(e.record(e.manifest(c))); err == nil {
		t.Fatal("an untrusted server was used")
	}
	e.untouched(t, "1.0.0")

	e.u.Cfg.CAFile = caFile
	if _, err := e.apply(e.record(e.manifest(c))); err != nil {
		t.Fatal(err)
	}
	if e.installed() != "1.1.0" {
		t.Error("not updated over https")
	}

	// A missing file is an error, and so is a redirect off the repository.
	missing := Component{Component: "agent", Version: "1.9.0", OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: c.SHA256}
	if _, err := e.apply(e.record(e.manifest(missing))); err == nil {
		t.Error("404 accepted")
	}
	redir := httptest.NewTLSServer(http.RedirectHandler("http://127.0.0.1:1/x", http.StatusFound))
	defer redir.Close()
	e.u.Cfg.Repository = redir.URL
	pemBytes = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: redir.Certificate().Raw})
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.apply(e.record(e.manifest(missing))); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("err = %v", err)
	}
}

func TestLoadConfig(t *testing.T) {
	e := newEnv(t)
	write := func(body string, mode os.FileMode) string {
		p := filepath.Join(t.TempDir(), "updater.json")
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	_ = e
	if _, err := LoadConfig(write(`{"tenant":"a","bogus":1}`, 0o600)); err == nil {
		t.Error("unknown field accepted")
	}
	if _, err := LoadConfig(write(`{"tenant":"a"}`, 0o600)); err == nil {
		t.Error("incomplete config accepted")
	}
	full := `{"tenant":"a","group":"g","agent_id":"x","ring":"r","release_keys":{"k":"` + strings.Repeat("A", 43) + `="},"enc_keys":{"k":"` + strings.Repeat("A", 43) + `="},
	"repository":"repo","agent_path":"bin/agent","agent_config":"agent.json","state_dir":"st","lock_file":"l","health_file":"h"}`
	p := write(full, 0o600)
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(c.Repository) || !filepath.IsAbs(c.StateDir) || c.ServiceName == "" {
		t.Errorf("%+v", c)
	}
	if runtime.GOOS != "windows" {
		if _, err := LoadConfig(write(full, 0o644)); err == nil {
			t.Error("world-readable config accepted")
		}
	}
	if _, err := LoadConfig(write(strings.Replace(full, `"repository":"repo"`, `"repository":"http://x/y"`, 1), 0o600)); err == nil {
		t.Error("http repository accepted")
	}
}
