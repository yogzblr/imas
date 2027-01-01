// Package agent is the agent core: it verifies a job, records it, runs it in a
// child process and returns a signed, sealed result.
package agent

import (
	"bytes"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/yogzblr/imas/v2/internal/proxy"
	"github.com/yogzblr/imas/v2/internal/secfile"
	"github.com/yogzblr/imas/v2/internal/settings"
	"github.com/yogzblr/imas/v2/internal/version"
)

// Config is agent.json. In the test setup jobctl writes it; later enrolment
// will. Relative paths are resolved against the file's directory.
type Config struct {
	Tenant  string `json:"tenant"`
	Group   string `json:"group"`
	AgentID string `json:"agent_id"`
	// JobKeys are the Ed25519 public keys jobs may be signed with.
	JobKeys map[string][]byte `json:"job_keys"`
	// EncKeys are the agent's X25519 private keys (current and previous).
	EncKeys map[string][]byte `json:"enc_keys"`
	// SignSeed is the seed of the Ed25519 key that signs results.
	SignSeed []byte `json:"sign_seed"`
	// AllowedActions is the one allowlist: the actions a job may name,
	// "appdeploy", and every action an appdeploy step may use.
	AllowedActions []string `json:"allowed_actions"`
	StateDir       string   `json:"state_dir"`

	// JobDir holds the per-job directories; default <state_dir>/jobs.
	JobDir string `json:"job_dir,omitempty"`
	// Inbox and Outbox are used by "agent serve".
	Inbox  string `json:"inbox,omitempty"`
	Outbox string `json:"outbox,omitempty"`
	// LockFile is shared by jobs and the sync loop and taken exclusively by
	// the updater; default <state_dir>/agent.lock.
	LockFile string `json:"lock_file,omitempty"`
	// HealthFile is written by "agent serve" and read by the updater;
	// default <state_dir>/health.json.
	HealthFile  string `json:"health_file,omitempty"`
	ServiceName string `json:"service_name,omitempty"`
	// MaxJobValiditySeconds is the longest nbf-to-exp a job may have;
	// default 86400 (24 hours).
	MaxJobValiditySeconds int `json:"max_job_validity_seconds,omitempty"`

	// Proxy is used by the sync loop and, as the only proxy variables, by the
	// children of jobs (HTTP actions). Absent means no proxy.
	Proxy *settings.Proxy `json:"proxy,omitempty"`
	// Limits are resource limits; absent means settings.DefaultLimits.
	Limits *settings.Limits `json:"limits,omitempty"`

	// Sync, if absent, turns the sync loop off.
	Sync       *settings.Sync                `json:"sync,omitempty"`
	Collectors map[string]settings.Collector `json:"collectors,omitempty"`
}

var collectorNames = []string{"fluent-bit", "otel-collector", "alloy"}

// LoadConfig reads the file and refuses one that others can read or write.
func LoadConfig(path string) (Config, error) {
	var c Config
	if err := secfile.Private(path); err != nil {
		return c, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	// A misspelt setting must not be silently ignored.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return c, fmt.Errorf("%s: data after the JSON value", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return c, err
	}
	c.defaults(filepath.Dir(abs))
	if err := c.validate(); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.checkKeyFiles(); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// checkKeyFiles checks the files the sync loop reads. One that is not there is
// left to the loop to report.
func (c *Config) checkKeyFiles() error {
	if c.Sync == nil {
		return nil
	}
	for _, f := range []struct {
		path  string
		check func(string) error
	}{{c.Sync.KeyFile, secfile.Private}, {c.Sync.CertFile, secfile.Protected}, {c.Sync.CAFile, secfile.Protected}} {
		if f.path == "" {
			continue
		}
		if err := f.check(f.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (c *Config) defaults(base string) {
	abs := func(p *string) {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(base, *p)
		}
	}
	abs(&c.StateDir)
	def := func(p *string, name string) {
		if *p == "" && c.StateDir != "" {
			*p = filepath.Join(c.StateDir, name)
		}
		abs(p)
	}
	def(&c.JobDir, "jobs")
	def(&c.Inbox, "inbox")
	def(&c.Outbox, "outbox")
	def(&c.LockFile, "agent.lock")
	def(&c.HealthFile, "health.json")
	if c.ServiceName == "" {
		c.ServiceName = settings.DefaultServiceName
	}
	if c.Proxy != nil {
		abs(&c.Proxy.CredentialsFile)
		abs(&c.Proxy.CAFile)
	}
	if c.Sync != nil {
		abs(&c.Sync.CAFile)
		abs(&c.Sync.CertFile)
		abs(&c.Sync.KeyFile)
	}
	for name, col := range c.Collectors {
		abs(&col.ConfigDir)
		c.Collectors[name] = col
	}
}

// defaultMaxValidity bounds how long a signed job stays usable.
const defaultMaxValidity = 24 * time.Hour

func (c *Config) maxValidity() time.Duration {
	if c.MaxJobValiditySeconds > 0 {
		return time.Duration(c.MaxJobValiditySeconds) * time.Second
	}
	return defaultMaxValidity
}

func (c *Config) validate() error {
	if c.Tenant == "" || c.AgentID == "" || c.StateDir == "" || len(c.SignSeed) != 32 {
		return errors.New("tenant, agent_id, state_dir and a 32-byte sign_seed are required")
	}
	if c.MaxJobValiditySeconds < 0 {
		return errors.New("max_job_validity_seconds is negative")
	}
	for id, k := range c.JobKeys {
		if len(k) != 32 {
			return fmt.Errorf("job key %q is not 32 bytes", id)
		}
	}
	for id, k := range c.EncKeys {
		if _, err := ecdh.X25519().NewPrivateKey(k); err != nil {
			return fmt.Errorf("encryption key %q: %w", id, err)
		}
	}
	if err := proxy.Check(c.Proxy); err != nil {
		return err
	}
	if c.Limits != nil {
		if err := checkLimits(*c.Limits); err != nil {
			return err
		}
	}
	for name := range c.Collectors {
		if !slices.Contains(collectorNames, name) {
			return fmt.Errorf("unknown collector %q", name)
		}
	}
	if c.Sync != nil {
		if c.Group == "" || c.Sync.URL == "" || c.Sync.CAFile == "" || c.Sync.CertFile == "" || c.Sync.KeyFile == "" {
			return errors.New("sync needs group, url, ca_file, cert_file and key_file")
		}
		for id, k := range c.Sync.ConfigKeys {
			if len(k) != 32 {
				return fmt.Errorf("config key %q is not 32 bytes", id)
			}
		}
	}
	return nil
}

// ConfigSync is the argument to configsync.Run. ok is false when the agent has
// no sync settings.
func (c Config) ConfigSync() (cs settings.ConfigSync, ok bool) {
	if c.Sync == nil {
		return cs, false
	}
	return settings.ConfigSync{
		Tenant: c.Tenant, Group: c.Group, AgentID: c.AgentID, AgentVersion: version.Version,
		StateDir: c.StateDir, LockFile: c.LockFile, Sync: *c.Sync, Collectors: c.Collectors,
		Proxy: c.Proxy,
	}, true
}

// limits returns the configured limits or the defaults.
// ResolvedLimits returns the configured limits or the defaults.
func (c *Config) ResolvedLimits() settings.Limits { return c.limits() }

func (c *Config) limits() settings.Limits {
	if c.Limits != nil {
		return *c.Limits
	}
	return settings.DefaultLimits()
}

func checkLimits(l settings.Limits) error {
	if l.ServiceMemoryBytes < 0 || l.ServiceTasks < 0 || l.ServiceCPUPercent < 0 || l.JobMemoryBytes < 0 ||
		l.JobTasks < 0 || l.JobCPUPercent < 0 || l.JobsTmpfsBytes < 0 || l.WatchdogRSSBytes < 0 ||
		l.WatchdogHandles < 0 || l.WatchdogSustainSecs < 0 {
		return errors.New("limits: a value is negative")
	}
	// A job must be stopped by its own limit, not by the core's.
	if l.ServiceMemoryBytes > 0 && l.JobMemoryBytes >= l.ServiceMemoryBytes {
		return errors.New("limits: job_memory_bytes must be below service_memory_bytes")
	}
	if l.ServiceTasks > 0 && l.JobTasks >= l.ServiceTasks {
		return errors.New("limits: job_tasks must be below service_tasks")
	}
	if l.WatchdogRSSBytes > 0 && l.ServiceMemoryBytes > 0 && l.WatchdogRSSBytes >= l.ServiceMemoryBytes {
		return errors.New("limits: watchdog_rss_bytes must be below service_memory_bytes")
	}
	return nil
}
