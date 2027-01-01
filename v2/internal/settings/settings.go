// Package settings holds the configuration sections that more than one build
// stream reads. It imports nothing else from this module.
package settings

// DefaultServiceName is the name the agent is installed under.
const DefaultServiceName = "imas-agent"

// Proxy is the outgoing HTTP proxy, "proxy" in agent.json and updater.json.
// Without it no proxy is used: the environment is not consulted.
type Proxy struct {
	// URL is http:// or https://, without credentials.
	URL string `json:"url"`
	// NoProxy is a comma-separated list of hosts, domains and CIDR blocks that
	// are reached directly.
	NoProxy string `json:"no_proxy,omitempty"`
	// CredentialsFile holds "user:password" on one line, for basic
	// authentication. Only the owner may read it.
	CredentialsFile string `json:"credentials_file,omitempty"`
	// CAFile is a PEM bundle added to the roots that an https proxy is
	// checked against.
	CAFile string `json:"ca_file,omitempty"`
}

// Limits are the resource limits, "limits" in agent.json. Zero means not set.
// The service values bound the whole service, jobs included; the job values
// bound each executor on its own and must stay below the service values, so
// that a job is stopped by its own limit and not by the core's.
type Limits struct {
	ServiceMemoryBytes  int64 `json:"service_memory_bytes,omitempty"`
	ServiceTasks        int   `json:"service_tasks,omitempty"`
	ServiceCPUPercent   int   `json:"service_cpu_percent,omitempty"`
	JobMemoryBytes      int64 `json:"job_memory_bytes,omitempty"`
	JobTasks            int   `json:"job_tasks,omitempty"`
	JobCPUPercent       int   `json:"job_cpu_percent,omitempty"`
	JobsTmpfsBytes      int64 `json:"jobs_tmpfs_bytes,omitempty"`
	WatchdogRSSBytes    int64 `json:"watchdog_rss_bytes,omitempty"`
	WatchdogHandles     int   `json:"watchdog_handles,omitempty"`
	WatchdogSustainSecs int   `json:"watchdog_sustain_seconds,omitempty"`
}

// AgentStats is the agent's self-report in the sync request ("agent_stats").
// Every field is always sent; last_exit is null until the agent has been
// restarted.
type AgentStats struct {
	UptimeS  int64   `json:"uptime_s"`
	Restarts int     `json:"restarts"`
	LastExit *string `json:"last_exit"`
	RSSBytes int64   `json:"rss_bytes"`
	Handles  int     `json:"handles"`
	// LimitsNotApplied names each limit that was asked for and could not be
	// set on this host; the agent does not claim it.
	LimitsNotApplied []string `json:"limits_not_applied,omitempty"`
	// Problems names what is wrong with the agent's own bookkeeping, for
	// example "stats_file" when restarts and last_exit cannot be kept on disk.
	Problems []string `json:"problems,omitempty"`
}

// DefaultLimits are the first values (v2/docs/contract-H.md). They are
// settings, not constants of the agent.
func DefaultLimits() Limits {
	return Limits{
		ServiceMemoryBytes: 1 << 30, ServiceTasks: 1024, ServiceCPUPercent: 200,
		JobMemoryBytes: 768 << 20, JobTasks: 512, JobCPUPercent: 100,
		JobsTmpfsBytes:   256 << 20,
		WatchdogRSSBytes: 256 << 20, WatchdogHandles: 4096, WatchdogSustainSecs: 300,
	}
}

// Sync configures the agent sync API (collector configuration).
type Sync struct {
	// URL is the https base URL; the client posts to <url>/v1/agent/sync.
	URL string `json:"url"`
	// CAFile is the only trust anchor for the server.
	CAFile   string `json:"ca_file"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	// ConfigKeys are the Ed25519 public keys that configuration files and
	// manifests may be signed with.
	ConfigKeys map[string][]byte `json:"config_keys"`
	// PollSeconds is the base poll interval; 0 means 60.
	PollSeconds int `json:"poll_seconds,omitempty"`
}

// Command is a program and its arguments, run without a shell. In an argument,
// "{dir}" is replaced by the directory holding the set being checked, and an
// argument containing "{file}" is repeated once per file, in name order.
type Command []string

// Step is either a command or an HTTP request. Exactly one of the two is set.
type Step struct {
	Command Command `json:"command,omitempty"`
	URL     string  `json:"url,omitempty"`
	// Method is used with URL; empty means GET for a health check and POST
	// for a reload.
	Method string `json:"method,omitempty"`
}

// Collector says how to drive one installed collector.
type Collector struct {
	ConfigDir string `json:"config_dir"`
	Validate  Step   `json:"validate"`
	// Reload is used when set, otherwise Restart.
	Reload         *Step `json:"reload,omitempty"`
	Restart        *Step `json:"restart,omitempty"`
	Health         Step  `json:"health"`
	TimeoutSeconds int   `json:"timeout_seconds,omitempty"`
}

// ConfigSync is what configsync.Run needs.
type ConfigSync struct {
	Tenant       string
	Group        string
	AgentID      string
	AgentVersion string
	StateDir     string
	LockFile     string
	Proxy        *Proxy
	// Stats, if set, returns the agent's self-report for each request.
	Stats func() AgentStats
	Sync  Sync
	// Collectors is keyed by "fluent-bit", "otel-collector" or "alloy".
	Collectors map[string]Collector
}

// Updater is updater.json: the updater's own configuration. jobctl init writes
// it in the test setup.
type Updater struct {
	Tenant  string `json:"tenant"`
	Group   string `json:"group"`
	AgentID string `json:"agent_id"`
	Ring    string `json:"ring"`
	// ReleaseKeys are Ed25519 public keys, separate from the job keys.
	ReleaseKeys map[string][]byte `json:"release_keys"`
	// EncKeys are the updater's X25519 private keys.
	EncKeys map[string][]byte `json:"enc_keys"`
	// Repository is a folder or an https base URL holding the binaries.
	Repository string `json:"repository"`
	// CAFile, if set, is the only trust anchor for an https repository.
	CAFile      string `json:"ca_file,omitempty"`
	AgentPath   string `json:"agent_path"`
	AgentConfig string `json:"agent_config"`
	StateDir    string `json:"state_dir"`
	// LockFile and HealthFile must be the ones in agent.json.
	LockFile    string `json:"lock_file"`
	HealthFile  string `json:"health_file"`
	ServiceName string `json:"service_name"`
	// StablePeriodSeconds is how long a new agent must stay healthy before an
	// update is committed; default 300.
	StablePeriodSeconds int `json:"stable_period_seconds,omitempty"`
	// Proxy is used to fetch the desired version and the binaries.
	Proxy *Proxy `json:"proxy,omitempty"`
}
