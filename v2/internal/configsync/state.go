package configsync

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// SeenFile is the highest version of a file that was accepted.
type SeenFile struct {
	Version int64  `json:"version"`
	SHA256  string `json:"sha256"`
}

// SeenManifest is the highest counter of a manifest that was accepted.
type SeenManifest struct {
	Counter   int64  `json:"counter"`
	FilesHash string `json:"files_hash"`
}

// CollectorState is what the agent knows about one collector.
type CollectorState struct {
	State        string `json:"state"`
	Health       string `json:"health"`
	LastGoodHash string `json:"last_good_hash"`
	Reason       string `json:"reason,omitempty"`
}

// State is kept on disk in <state_dir>/configsync/state.json. File versions and
// manifest counters are keyed by tenant (own or "*"), so that no entry of one
// tenant can stand in for another's.
type State struct {
	// Files is keyed "<tenant>/<collector>/<name>".
	Files map[string]SeenFile `json:"files"`
	// Manifests is keyed "<tenant>/<group>".
	Manifests map[string]SeenManifest `json:"manifests"`
	// Hash is the hash of the last set that was received and tried.
	Hash string `json:"hash"`
	// FailedHash is the set whose apply failed; it is not tried again until
	// the server sends a set with another hash.
	FailedHash string                    `json:"failed_hash,omitempty"`
	State      string                    `json:"state"`
	Collectors map[string]CollectorState `json:"collectors"`
}

func fileKey(tenant, collector, name string) string { return tenant + "/" + collector + "/" + name }
func manifestKey(tenant, group string) string       { return tenant + "/" + group }

func newState() *State {
	return &State{
		Files: map[string]SeenFile{}, Manifests: map[string]SeenManifest{},
		Collectors: map[string]CollectorState{}, State: StateApplied,
	}
}

func statePath(dir string) string { return filepath.Join(dir, "configsync", "state.json") }

// loadState reads the state; a missing file is an empty state. A file that
// cannot be read is an error: starting empty would forget the highest versions
// and allow a rollback.
func loadState(stateDir string) (*State, error) {
	data, err := os.ReadFile(statePath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return newState(), nil
	}
	if err != nil {
		return nil, err
	}
	s := newState()
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("configsync state: %w", err)
	}
	if s.Files == nil {
		s.Files = map[string]SeenFile{}
	}
	if s.Manifests == nil {
		s.Manifests = map[string]SeenManifest{}
	}
	if s.Collectors == nil {
		s.Collectors = map[string]CollectorState{}
	}
	return s, nil
}

// save replaces the file atomically.
func (s *State) save(stateDir string) error {
	path := statePath(stateDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op once renamed
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
