// Package configsync fetches signed collector configuration over the agent
// sync API and applies it (BUILD.md, step 10). See docs/contract-F.md.
package configsync

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"

	"github.com/yogzblr/imas/v2/internal/canon"
)

// Collectors the sync API can carry, in the order they are applied.
var CollectorNames = []string{"fluent-bit", "otel-collector", "alloy"}

// SharedTenant is the tenant of a file or manifest shared by all tenants.
const SharedTenant = "*"

// Limits that keep a hostile or broken server from filling the disk.
const (
	MaxResponseBytes = 32 << 20
	MaxFiles         = 500
	MaxFileBytes     = 1 << 20
)

// Poll states and collector health values of the request.
const (
	StateApplied  = "applied"
	StateApplying = "applying"
	StateFailed   = "failed"
	StateStale    = "stale"

	HealthHealthy   = "healthy"
	HealthUnhealthy = "unhealthy"
	HealthStopped   = "stopped"
)

var nameRE = regexp.MustCompile(`^[0-9]{3}-[A-Za-z0-9._-]{1,100}$`)

// ValidName reports whether name is a configuration file name.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// AgentStats is optional and informational.
type AgentStats struct {
	UptimeS  int64  `json:"uptime_s"`
	Restarts int    `json:"restarts"`
	LastExit string `json:"last_exit,omitempty"`
	RSSBytes int64  `json:"rss_bytes,omitempty"`
	Handles  int    `json:"handles,omitempty"`
}

// CollectorStatus is one collector's part of a request.
type CollectorStatus struct {
	State        string `json:"state"`
	Health       string `json:"health"`
	LastGoodHash string `json:"last_good_hash"`
	Reason       string `json:"reason,omitempty"`
}

// Request is the body of POST /v1/agent/sync.
type Request struct {
	AgentID      string      `json:"agent_id"`
	AgentVersion string      `json:"agent_version"`
	OS           string      `json:"os"`
	Clock        string      `json:"clock"`
	AgentStats   *AgentStats `json:"agent_stats,omitempty"`
	Collectors   []string    `json:"collectors"`
	Hash         string      `json:"hash"`
	State        string      `json:"state"`
	// Reason is an extension: why the last response was refused ("" if it was
	// not). See docs/contract-F.md.
	Reason          string                     `json:"reason,omitempty"`
	CollectorStatus map[string]CollectorStatus `json:"collector_status"`
}

// File is one configuration file of a response.
type File struct {
	Tenant    string `json:"tenant"`
	Collector string `json:"collector"`
	Name      string `json:"name"`
	Encoding  string `json:"encoding"`
	Content   string `json:"content"`
	SHA256    string `json:"sha256"`
	Version   int64  `json:"version"`
	KeyID     string `json:"key_id"`
	Signature []byte `json:"signature"`
}

// ManifestFile is an entry of a manifest.
type ManifestFile struct {
	Collector string `json:"collector"`
	Name      string `json:"name"`
	Version   int64  `json:"version"`
	SHA256    string `json:"sha256"`
}

// Manifest lists the files of one tenant (or of the shared set) for a group.
type Manifest struct {
	Tenant    string         `json:"tenant"`
	Group     string         `json:"group"`
	Counter   int64          `json:"counter"`
	Files     []ManifestFile `json:"files"`
	NotAfter  string         `json:"not_after"`
	KeyID     string         `json:"key_id"`
	Signature []byte         `json:"signature"`
}

// Response is the 200 body of the sync API.
type Response struct {
	Hash       string     `json:"hash"`
	ServerTime string     `json:"server_time"`
	Manifests  []Manifest `json:"manifests"`
	Files      []File     `json:"files"`
}

// FileSigned is what a file signature covers. Group is the agent's own and the
// status is always "active".
func FileSigned(f File, group string) ([]byte, error) {
	return canon.Marshal(map[string]any{
		"tenant": f.Tenant, "group": group, "collector": f.Collector, "name": f.Name,
		"status": "active", "sha256": f.SHA256, "version": f.Version, "key_id": f.KeyID,
	})
}

// ManifestSigned is what a manifest signature covers: every field but the
// signature.
func ManifestSigned(m Manifest) ([]byte, error) {
	files := make([]any, 0, len(m.Files))
	for _, f := range m.Files {
		files = append(files, map[string]any{
			"collector": f.Collector, "name": f.Name, "version": f.Version, "sha256": f.SHA256,
		})
	}
	return canon.Marshal(map[string]any{
		"tenant": m.Tenant, "group": m.Group, "counter": m.Counter, "files": files,
		"not_after": m.NotAfter, "key_id": m.KeyID,
	})
}

// SignFile and SignManifest are for the test backend (jobctl).
func SignFile(key ed25519.PrivateKey, f File, group string) (File, error) {
	msg, err := FileSigned(f, group)
	if err != nil {
		return f, err
	}
	f.Signature = ed25519.Sign(key, msg)
	return f, nil
}

func SignManifest(key ed25519.PrivateKey, m Manifest) (Manifest, error) {
	msg, err := ManifestSigned(m)
	if err != nil {
		return m, err
	}
	m.Signature = ed25519.Sign(key, msg)
	return m, nil
}

// Entry is one active file of a set, for hashing.
type Entry struct{ Collector, Name, SHA256 string }

// SetHash is the hash of a set: one line "<collector>/<name> <sha256>\n" per
// file, sorted byte-wise by "<collector>/<name>", then SHA-256 of the text. An
// empty set hashes the empty text.
func SetHash(entries []Entry) string {
	lines := make([]string, len(entries))
	for i, e := range entries {
		lines[i] = e.Collector + "/" + e.Name + " " + e.SHA256 + "\n"
	}
	// All lines have the same shape, so sorting them sorts by the key; a
	// name cannot contain a space, so the order matches sorting by key.
	sort.Slice(lines, func(i, j int) bool {
		return strings.SplitN(lines[i], " ", 2)[0] < strings.SplitN(lines[j], " ", 2)[0]
	})
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	return hex.EncodeToString(sum[:])
}

// ContentHash is the sha256 of decoded file content, as hex.
func ContentHash(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}
