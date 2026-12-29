// Package agent is the agent core: it verifies a job, records it, runs it in a
// child process and returns a signed, sealed result.
package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
)

// Config holds the agent's identity and keys. In the test setup jobctl writes
// it; later enrolment will.
type Config struct {
	Tenant  string `json:"tenant"`
	AgentID string `json:"agent_id"`
	// JobKeys are the Ed25519 public keys jobs may be signed with.
	JobKeys map[string][]byte `json:"job_keys"`
	// EncKeys are the agent's X25519 private keys (current and previous).
	EncKeys map[string][]byte `json:"enc_keys"`
	// SignSeed is the seed of the Ed25519 key that signs results.
	SignSeed       []byte   `json:"sign_seed"`
	AllowedActions []string `json:"allowed_actions"`
	StateDir       string   `json:"state_dir"`
}

// LoadConfig reads the file and refuses one that others can read or write.
func LoadConfig(path string) (Config, error) {
	var c Config
	info, err := os.Stat(path)
	if err != nil {
		return c, err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return c, fmt.Errorf("%s holds private keys: set its mode to 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c, err
	}
	if c.Tenant == "" || c.AgentID == "" || c.StateDir == "" || len(c.SignSeed) != 32 {
		return c, fmt.Errorf("%s: tenant, agent_id, state_dir and a 32-byte sign_seed are required", path)
	}
	return c, nil
}
