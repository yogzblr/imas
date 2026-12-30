package updater

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/health"
	"github.com/yogzblr/imas/v2/internal/service"
	"github.com/yogzblr/imas/v2/internal/settings"
)

const (
	relKeyID = "release-test"
	encKeyID = "u-test"
)

var (
	buildDir  string
	buildOnce sync.Once
	builds    = map[string]string{}
	buildMu   sync.Mutex
)

func TestMain(m *testing.M) {
	code := m.Run()
	if buildDir != "" {
		os.RemoveAll(buildDir)
	}
	os.Exit(code)
}

// fakeAgent builds testdata/fakeagent with the given version, once per version.
func fakeAgent(t testing.TB, version string) string {
	t.Helper()
	buildMu.Lock()
	defer buildMu.Unlock()
	buildOnce.Do(func() {
		var err error
		if buildDir, err = os.MkdirTemp("", "fakeagent"); err != nil {
			t.Fatal(err)
		}
	})
	if p, ok := builds[version]; ok {
		return p
	}
	out := filepath.Join(buildDir, version+binExt())
	cmd := exec.Command("go", "build", "-ldflags", "-X main.version="+version, "-o", out, "./testdata/fakeagent")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fakeagent: %v: %s", err, msg)
	}
	builds[version] = out
	return out
}

func binExt() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func sha(t testing.TB, path string) string {
	t.Helper()
	h, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// fakeService plays the service manager. Starting it makes the installed
// binary "report health" unless a test says otherwise.
type fakeService struct {
	t       *testing.T
	cfg     settings.Updater
	status  service.Status
	noStart error // Start fails with this
	noStop  error
	mute    bool // Start works but the agent never reports health
	mu      sync.Mutex
	calls_  []string
	onStart func()
}

func (f *fakeService) record(c string) {
	f.mu.Lock()
	f.calls_ = append(f.calls_, c)
	f.mu.Unlock()
}

func (f *fakeService) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls_...)
}

func (f *fakeService) reset() {
	f.mu.Lock()
	f.calls_ = nil
	f.mu.Unlock()
}

func (f *fakeService) Install(context.Context, service.Spec) error { return nil }
func (f *fakeService) Uninstall(context.Context, string) error     { return nil }
func (f *fakeService) Status(context.Context, string) (service.Status, error) {
	return f.status, nil
}
func (f *fakeService) Stop(context.Context, string) error {
	f.record("stop")
	if f.noStop != nil {
		return f.noStop
	}
	f.status = service.Stopped
	return nil
}
func (f *fakeService) Start(context.Context, string) error {
	f.record("start")
	if f.onStart != nil {
		f.onStart()
	}
	if f.noStart != nil {
		err := f.noStart
		f.noStart = nil // only the first start fails
		return err
	}
	f.status = service.Running
	if f.mute {
		f.mute = false // only the first start is silent
		return nil
	}
	// The agent that starts reports the version of the binary on disk.
	out, err := exec.Command(f.cfg.AgentPath, "version").Output()
	if err != nil {
		return nil // a broken binary does not come up
	}
	v := string(out)
	for len(v) > 0 && (v[len(v)-1] == '\n' || v[len(v)-1] == '\r') {
		v = v[:len(v)-1]
	}
	return health.Write(f.cfg.HealthFile, health.Record{Version: v, PID: 1, Time: time.Now().Add(time.Second)})
}

// env is an installation: an agent at 1.0.0, a repository, keys, a service.
type env struct {
	t       *testing.T
	dir     string
	u       *Updater
	svc     *fakeService
	relPriv ed25519.PrivateKey
	encPub  []byte
	repo    string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	relPub, relPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := settings.Updater{
		Tenant: "acme", Group: "web", AgentID: "a-1", Ring: "prod",
		ReleaseKeys: map[string][]byte{relKeyID: relPub},
		EncKeys:     map[string][]byte{encKeyID: encPriv.Bytes()},
		Repository:  filepath.Join(dir, "repo"),
		AgentPath:   filepath.Join(dir, "bin", "agent"+binExt()),
		AgentConfig: filepath.Join(dir, "agent.json"),
		StateDir:    filepath.Join(dir, "state"),
		LockFile:    filepath.Join(dir, "agent.lock"),
		HealthFile:  filepath.Join(dir, "health.json"),
		ServiceName: "imas-agent",
	}
	for _, d := range []string{filepath.Dir(cfg.AgentPath), cfg.Repository} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	copyTo(t, fakeAgent(t, "1.0.0"), cfg.AgentPath)
	svc := &fakeService{t: t, cfg: cfg, status: service.Running}
	e := &env{t: t, dir: dir, svc: svc, relPriv: relPriv, encPub: encPriv.PublicKey().Bytes(), repo: cfg.Repository}
	e.u = &Updater{Cfg: cfg, Svc: svc, HealthTimeout: 3 * time.Second, LockTimeout: 5 * time.Second, SelfTestTimeout: 20 * time.Second,
		StablePeriod: 100 * time.Millisecond}
	return e
}

func copyTo(t testing.TB, src, dst string) {
	t.Helper()
	if _, err := copyFileAtomic(src, dst, 0o755); err != nil {
		t.Fatal(err)
	}
}

// publish puts the fake agent of that version in the repository and returns its
// manifest entry.
func (e *env) publish(version string) Component {
	e.t.Helper()
	src := fakeAgent(e.t, version)
	c := Component{Component: ComponentAgent, Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: sha(e.t, src)}
	dst := filepath.Join(append([]string{e.repo}, repoPath(c)...)...)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		e.t.Fatal(err)
	}
	copyTo(e.t, src, dst)
	return c
}

func (e *env) manifest(cs ...Component) Manifest {
	return Manifest{Tenant: "acme", Group: "web", Ring: "prod", Components: cs, KeyID: relKeyID, Version: FormatVersion}
}

func (e *env) record(m Manifest) []byte {
	e.t.Helper()
	r, err := Sign(m, e.relPriv, encKeyID, e.encPub)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *env) installed() string {
	e.t.Helper()
	v, err := binaryVersion(context.Background(), e.u.Cfg.AgentPath)
	if err != nil {
		e.t.Fatal(err)
	}
	return v
}

func (e *env) apply(rec []byte) (Result, error) {
	return e.u.Apply(context.Background(), rec)
}

func hexOf(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

var _ = errors.New
