package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// configWithSync writes an agent.json naming three files, and makes the one
// called open readable and writable by everyone.
func configWithSync(t *testing.T, open string) string {
	t.Helper()
	dir := t.TempDir()
	file := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		restrictForTest(t, p)
		if name == open {
			openToEveryone(t, p)
		}
		return p
	}
	data, err := json.Marshal(Config{
		Tenant: "acme", Group: "web", AgentID: "a-1", StateDir: filepath.Join(dir, "state"), SignSeed: make([]byte, 32),
		Sync: &settings.Sync{URL: "https://127.0.0.1:1", CAFile: file("ca.crt"), CertFile: file("agent.crt"), KeyFile: file("agent.key"),
			ConfigKeys: map[string][]byte{"k": make([]byte, 32)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	restrictForTest(t, path)
	return path
}

// The files the sync loop reads are checked like agent.json.
func TestSyncKeyFilesAreChecked(t *testing.T) {
	if _, err := LoadConfig(configWithSync(t, "")); err != nil {
		t.Fatalf("private files: %v", err)
	}
	for _, name := range []string{"agent.key", "agent.crt", "ca.crt"} {
		if _, err := LoadConfig(configWithSync(t, name)); err == nil {
			t.Errorf("%s open to everyone: accepted", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
}
