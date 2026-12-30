package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yogzblr/imas/v2/internal/settings"
	"github.com/yogzblr/imas/v2/internal/updater"
)

func TestUpdateWritesASealedSignedManifest(t *testing.T) {
	dir := t.TempDir()
	must(t, "init", "-dir", dir)
	bin := filepath.Join(dir, "newagent")
	if err := os.WriteFile(bin, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	var cfg settings.Updater
	data, err := os.ReadFile(filepath.Join(dir, "updater.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "update.json")
	repo := filepath.Join(dir, "r")
	must(t, "update", "-backend", filepath.Join(dir, "backend.json"), "-version", "1.2.3", "-min-version", "1.0.0",
		"-binary", bin, "-repo", repo, "-out", out)
	rec, _ := os.ReadFile(out)
	if strings.Contains(string(rec), "1.2.3") || strings.Contains(string(rec), "http") {
		t.Error("record is not sealed")
	}
	m, err := updater.Open(rec, cfg.EncKeys, cfg.ReleaseKeys)
	if err != nil {
		t.Fatal(err)
	}
	c := m.Components[0]
	if c.Version != "1.2.3" || c.MinVersion != "1.0.0" || m.Ring != "test" || m.Check() != nil {
		t.Fatalf("%+v", m)
	}
	if _, err := os.Stat(filepath.Join(append([]string{repo}, updater.RepoPath(c)...)...)); err != nil {
		t.Error("binary not in the repository:", err)
	}

	for _, f := range []string{"bad-signature", "unknown-key"} {
		must(t, "update", "-backend", filepath.Join(dir, "backend.json"), "-version", "1.2.3", "-binary", bin, "-fault", f, "-out", filepath.Join(dir, f+".json"))
		rec, _ := os.ReadFile(filepath.Join(dir, f+".json"))
		if _, err := updater.Open(rec, cfg.EncKeys, cfg.ReleaseKeys); err == nil {
			t.Errorf("%s: accepted", f)
		}
	}
	for _, f := range []string{"bad-hash", "wrong-ring", "wrong-tenant"} {
		must(t, "update", "-backend", filepath.Join(dir, "backend.json"), "-version", "1.2.3", "-binary", bin, "-fault", f, "-out", filepath.Join(dir, f+".json"))
	}
	if _, err := ctl(t, "update", "-backend", filepath.Join(dir, "backend.json"), "-version", "1.2.3", "-binary", bin, "-fault", "nope"); err == nil {
		t.Error("unknown fault accepted")
	}
	if _, err := ctl(t, "update", "-backend", filepath.Join(dir, "backend.json"), "-version", "1.2.3"); err == nil {
		t.Error("missing binary accepted")
	}
}
