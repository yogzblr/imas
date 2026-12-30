package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/yogzblr/imas/v2/internal/health"
	"github.com/yogzblr/imas/v2/internal/lock"
	"github.com/yogzblr/imas/v2/internal/service"
	"github.com/yogzblr/imas/v2/internal/settings"
)

// Defaults for the waits. HealthTimeout is the 60 seconds of BUILD.md step 11.
const (
	DefaultHealthTimeout   = 60 * time.Second
	DefaultLockTimeout     = time.Hour
	DefaultSelfTestTimeout = 30 * time.Second
)

// Updater applies updates to one agent installation.
type Updater struct {
	Cfg settings.Updater
	Svc service.Controller
	Log *slog.Logger
	Now func() time.Time

	// GOOS and GOARCH default to the running platform; tests change them.
	GOOS, GOARCH string
	// HealthTimeout, LockTimeout and SelfTestTimeout default to the constants.
	HealthTimeout, LockTimeout, SelfTestTimeout time.Duration

	// crashAt, for tests, makes the updater stop dead (a panic that no code
	// handles but the test) right after it has written that journal phase,
	// as a kill would.
	crashAt string
}

// Result says what Apply did.
type Result struct {
	// Updated is false when the installed version is already the one asked for.
	Updated  bool
	From, To string
}

func (u *Updater) defaults() {
	if u.Log == nil {
		u.Log = slog.New(slog.DiscardHandler)
	}
	if u.Now == nil {
		u.Now = time.Now
	}
	if u.GOOS == "" {
		u.GOOS = runtime.GOOS
	}
	if u.GOARCH == "" {
		u.GOARCH = runtime.GOARCH
	}
	if u.HealthTimeout == 0 {
		u.HealthTimeout = DefaultHealthTimeout
	}
	if u.LockTimeout == 0 {
		u.LockTimeout = DefaultLockTimeout
	}
	if u.SelfTestTimeout == 0 {
		u.SelfTestTimeout = DefaultSelfTestTimeout
	}
}

// Journal phases, in order. A journal in any phase but committed is rolled back.
const (
	phaseStopping  = "stopping"  // the service may be stopped; no file has changed
	phaseSwapping  = "swapping"  // the agent file may be old or new, never partial
	phaseStarting  = "starting"  // the new file is in place
	phaseCommitted = "committed" // the new agent answered; only clean-up is left
)

// journal is written before each step that changes the system, so that an
// updater killed at any point can be finished or undone by Recover.
type journal struct {
	Phase      string `json:"phase"`
	From       string `json:"from"`
	To         string `json:"to"`
	Backup     string `json:"backup"`
	BackupSHA  string `json:"backup_sha256"`
	WasRunning bool   `json:"was_running"`
}

type stateFile struct {
	// Highest is the highest version this updater has installed and seen
	// healthy. It is kept so that an older release cannot be installed even if
	// the installed binary was replaced by hand.
	Highest string `json:"highest"`
}

func (u *Updater) path(name ...string) string {
	return filepath.Join(append([]string{u.Cfg.StateDir}, name...)...)
}

// Apply verifies an update record and installs the agent it names.
//
// Order: verify the record, check identity, platform and versions, stage the
// binary and check its SHA-256, run its self-test, take the exclusive lock
// (which waits for running jobs and configuration applies), stop the service,
// swap the file, start the service and wait for it to report health. If the new
// agent does not, the old one is put back. Nothing changes before the service
// is stopped.
func (u *Updater) Apply(ctx context.Context, record []byte) (Result, error) {
	u.defaults()
	var res Result
	m, err := Open(record, u.Cfg.EncKeys, u.Cfg.ReleaseKeys)
	if err != nil {
		return res, err
	}
	if m.Tenant != u.Cfg.Tenant || m.Group != u.Cfg.Group {
		return res, errors.New("manifest: it is for another tenant or group")
	}
	if m.Ring != u.Cfg.Ring {
		return res, fmt.Errorf("manifest: it is for ring %q, not %q", m.Ring, u.Cfg.Ring)
	}
	if err := m.Check(); err != nil {
		return res, fmt.Errorf("manifest: %w", err)
	}
	c, err := u.pick(m)
	if err != nil {
		return res, err
	}
	res.To = c.Version

	if err := os.MkdirAll(u.path("staging"), 0o700); err != nil {
		return res, err
	}
	if err := os.MkdirAll(u.path("backup"), 0o700); err != nil {
		return res, err
	}
	// One updater at a time. It is taken before the agent lock, always.
	one, err := u.lock(ctx, u.path("updater.lock"))
	if err != nil {
		return res, err
	}
	defer one.Unlock()
	// Whatever an earlier, killed updater left is finished or undone first.
	if err := u.recover(ctx); err != nil {
		return res, fmt.Errorf("an earlier update is unfinished: %w", err)
	}
	// Staged files are never reused.
	_ = os.RemoveAll(u.path("staging"))
	if err := os.MkdirAll(u.path("staging"), 0o700); err != nil {
		return res, err
	}
	defer os.RemoveAll(u.path("staging"))

	from, err := u.installedVersion(ctx)
	if err != nil {
		return res, fmt.Errorf("installed agent: %w", err)
	}
	res.From = from
	if err := u.checkVersions(c, from); err != nil {
		return res, err
	}
	if cmp, _ := compareVersions(c.Version, from); cmp == 0 {
		u.Log.Info("update: already current", "version", from)
		return res, nil
	}

	staged := u.path("staging", binaryName(u.GOOS))
	if err := u.fetch(ctx, c, staged); err != nil {
		return res, err
	}
	if err := u.selfTest(ctx, staged, c.Version); err != nil {
		return res, err
	}
	u.Log.Info("update: staged", "from", from, "to", c.Version)

	// Waits for running jobs and configuration applies; new ones queue behind it.
	lctx, cancel := context.WithTimeout(ctx, u.LockTimeout)
	defer cancel()
	ex, err := lock.Exclusive(lctx, u.Cfg.LockFile)
	if err != nil {
		return res, fmt.Errorf("agent lock: %w", err)
	}
	defer ex.Unlock()

	// From here on a signal must not leave the agent half way.
	dctx := context.WithoutCancel(ctx)
	st, err := u.Svc.Status(dctx, u.Cfg.ServiceName)
	if err != nil {
		return res, fmt.Errorf("service: %w", err)
	}
	if st == service.NotInstalled {
		return res, fmt.Errorf("service %q is not installed", u.Cfg.ServiceName)
	}
	info, err := os.Stat(u.Cfg.AgentPath)
	if err != nil {
		return res, err
	}
	backup := u.path("backup", "agent.previous")
	backupSHA, err := copyFileAtomic(u.Cfg.AgentPath, backup, 0o700)
	if err != nil {
		return res, fmt.Errorf("back up the agent: %w", err)
	}
	j := journal{Phase: phaseStopping, From: from, To: c.Version, Backup: backup, BackupSHA: backupSHA, WasRunning: st == service.Running}
	if err := u.writeJournal(j); err != nil {
		return res, err
	}
	fail := func(cause error) (Result, error) {
		if rerr := u.rollback(dctx, j); rerr != nil {
			return res, fmt.Errorf("%w; rollback failed, run \"updater recover\": %v", cause, rerr)
		}
		return res, fmt.Errorf("%w; the previous agent %s is back", cause, from)
	}

	if err := u.Svc.Stop(dctx, u.Cfg.ServiceName); err != nil {
		return fail(fmt.Errorf("stop the service: %w", err))
	}
	j.Phase = phaseSwapping
	if err := u.writeJournal(j); err != nil {
		return fail(err)
	}
	if _, err := copyFileAtomic(staged, u.Cfg.AgentPath, info.Mode().Perm()); err != nil {
		return fail(fmt.Errorf("install the new agent: %w", err))
	}
	j.Phase = phaseStarting
	if err := u.writeJournal(j); err != nil {
		return fail(err)
	}
	since := u.Now()
	if err := u.Svc.Start(dctx, u.Cfg.ServiceName); err != nil {
		return fail(fmt.Errorf("start the service: %w", err))
	}
	if err := u.waitHealthy(dctx, c.Version, since); err != nil {
		return fail(fmt.Errorf("the new agent %s: %w", c.Version, err))
	}
	j.Phase = phaseCommitted
	if err := u.writeJournal(j); err != nil {
		return fail(err)
	}
	if err := u.finish(j); err != nil {
		return res, err
	}
	u.Log.Info("update: done", "from", from, "to", c.Version)
	res.Updated = true
	return res, nil
}

// pick returns the manifest's entry for this platform.
func (u *Updater) pick(m Manifest) (Component, error) {
	var found []Component
	for _, c := range m.Components {
		if c.OS == u.GOOS && c.Arch == u.GOARCH {
			found = append(found, c)
		}
	}
	switch len(found) {
	case 0:
		return Component{}, fmt.Errorf("manifest: no component for %s/%s", u.GOOS, u.GOARCH)
	case 1:
		return found[0], nil
	}
	return Component{}, fmt.Errorf("manifest: more than one component for %s/%s", u.GOOS, u.GOARCH)
}

// checkVersions refuses a downgrade and an update that skips a required one.
func (u *Updater) checkVersions(c Component, installed string) error {
	if c.MinVersion != "" {
		if cmp, err := compareVersions(installed, c.MinVersion); err != nil || cmp < 0 {
			return fmt.Errorf("installed version %s is older than the minimum %s for this update", installed, c.MinVersion)
		}
	}
	floor := installed
	var st stateFile
	if data, err := os.ReadFile(u.path("state.json")); err == nil {
		if err := json.Unmarshal(data, &st); err != nil {
			return fmt.Errorf("state.json: %w", err)
		}
		if _, err := parseVersion(st.Highest); err == nil {
			if cmp, _ := compareVersions(st.Highest, floor); cmp > 0 {
				floor = st.Highest
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if cmp, err := compareVersions(c.Version, floor); err != nil || cmp < 0 {
		return fmt.Errorf("version %s is older than %s: a downgrade is refused", c.Version, floor)
	}
	return nil
}

func (u *Updater) installedVersion(ctx context.Context) (string, error) {
	return binaryVersion(ctx, u.Cfg.AgentPath)
}

func binaryVersion(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return "", fmt.Errorf("%s version: %w", filepath.Base(path), err)
	}
	v := strings.TrimSpace(string(out))
	if _, err := parseVersion(v); err != nil {
		return "", err
	}
	return v, nil
}

// selfTest runs the staged binary's "selftest" with the agent's configuration
// and checks that it reports the version the manifest promised. Its output is
// not repeated: it is not trusted until it has passed.
func (u *Updater) selfTest(ctx context.Context, staged, want string) error {
	got, err := binaryVersion(ctx, staged)
	if err != nil {
		return fmt.Errorf("staged agent: %w", err)
	}
	if got != want {
		return fmt.Errorf("staged agent reports version %s, not %s", got, want)
	}
	ctx, cancel := context.WithTimeout(ctx, u.SelfTestTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, staged, "selftest", "-config", u.Cfg.AgentConfig)
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("staged agent: selftest failed: %w", err)
	}
	return nil
}

func (u *Updater) lock(ctx context.Context, path string) (*lock.Lock, error) {
	ctx, cancel := context.WithTimeout(ctx, u.LockTimeout)
	defer cancel()
	l, err := lock.Exclusive(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("lock %s: %w", filepath.Base(path), err)
	}
	return l, nil
}

// waitHealthy waits for a health record of the given version written after
// since.
func (u *Updater) waitHealthy(ctx context.Context, version string, since time.Time) error {
	deadline := time.NewTimer(u.HealthTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if r, err := health.Read(u.Cfg.HealthFile); err == nil && r.Version == version && r.Time.After(since) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("did not report health within %s", u.HealthTimeout)
		case <-tick.C:
		}
	}
}

func (u *Updater) writeJournal(j journal) error {
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(u.path("journal.json"), data, 0o600); err != nil {
		return err
	}
	if u.crashAt == j.Phase {
		panic(errCrash)
	}
	return nil
}

var errCrash = errors.New("simulated crash")

func (u *Updater) readJournal() (*journal, error) {
	data, err := os.ReadFile(u.path("journal.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var j journal
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, fmt.Errorf("journal.json: %w", err)
	}
	return &j, nil
}

// finish records the installed version as the highest and clears the journal.
func (u *Updater) finish(j journal) error {
	data, err := json.Marshal(stateFile{Highest: j.To})
	if err != nil {
		return err
	}
	if err := writeFileAtomic(u.path("state.json"), data, 0o600); err != nil {
		return err
	}
	if err := os.Remove(u.path("journal.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.Remove(j.Backup)
	return nil
}

// rollback puts the previous agent back and starts it if it was running.
func (u *Updater) rollback(ctx context.Context, j journal) error {
	u.Log.Warn("update: rolling back", "phase", j.Phase, "from", j.From, "to", j.To)
	if err := u.Svc.Stop(ctx, u.Cfg.ServiceName); err != nil {
		return fmt.Errorf("stop the service: %w", err)
	}
	cur, err := fileSHA256(u.Cfg.AgentPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if cur != j.BackupSHA {
		got, err := fileSHA256(j.Backup)
		if err != nil {
			return fmt.Errorf("backup: %w", err)
		}
		if got != j.BackupSHA {
			return errors.New("backup does not match its recorded SHA-256")
		}
		if _, err := copyFileAtomic(j.Backup, u.Cfg.AgentPath, 0o755); err != nil {
			return fmt.Errorf("restore the agent: %w", err)
		}
	}
	if j.WasRunning {
		st, err := u.Svc.Status(ctx, u.Cfg.ServiceName)
		if err != nil {
			return err
		}
		since := u.Now()
		u.Log.Warn("TEMPORARY rollback state", "service", st, "since", since)
		if st != service.Running {
			if err := u.Svc.Start(ctx, u.Cfg.ServiceName); err != nil {
				return fmt.Errorf("start the service: %w", err)
			}
		}
		if err := u.waitHealthy(ctx, j.From, since); err != nil {
			return fmt.Errorf("the previous agent %s: %w", j.From, err)
		}
	}
	if err := os.Remove(u.path("journal.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.Remove(j.Backup)
	return nil
}

// Recover finishes or undoes an update that was interrupted, for example by a
// crash or a reboot. It does nothing when there is none.
func (u *Updater) Recover(ctx context.Context) error {
	u.defaults()
	if err := os.MkdirAll(u.path("backup"), 0o700); err != nil {
		return err
	}
	one, err := u.lock(ctx, u.path("updater.lock"))
	if err != nil {
		return err
	}
	defer one.Unlock()
	return u.recover(ctx)
}

func (u *Updater) recover(ctx context.Context) error {
	j, err := u.readJournal()
	if err != nil || j == nil {
		return err
	}
	lctx, cancel := context.WithTimeout(ctx, u.LockTimeout)
	defer cancel()
	ex, err := lock.Exclusive(lctx, u.Cfg.LockFile)
	if err != nil {
		return fmt.Errorf("agent lock: %w", err)
	}
	defer ex.Unlock()
	dctx := context.WithoutCancel(ctx)
	if j.Phase == phaseCommitted {
		return u.finish(*j)
	}
	return u.rollback(dctx, *j)
}
