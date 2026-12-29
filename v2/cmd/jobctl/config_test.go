package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/agent"
	"github.com/yogzblr/imas/v2/internal/configsync"
	"github.com/yogzblr/imas/v2/internal/settings"
)

func writeSet(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func verifierFor(t *testing.T, dir string, seen *configsync.State) configsync.Verifier {
	t.Helper()
	b, err := loadBackend(filepath.Join(dir, "backend.json"))
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(b.ConfigSeed).Public().(ed25519.PublicKey)
	if seen == nil {
		seen = &configsync.State{Files: map[string]configsync.SeenFile{}, Manifests: map[string]configsync.SeenManifest{}}
	}
	return configsync.Verifier{
		Tenant: b.Tenant, Group: b.Group, Keys: map[string][]byte{configKeyID: pub},
		Installed: configsync.CollectorNames, Now: time.Now(), Seen: seen,
	}
}

func readSet(t *testing.T, path string) configsync.Response {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var r configsync.Response
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestConfigSignsASetTheAgentAccepts(t *testing.T) {
	dir := t.TempDir()
	must(t, "init", "-dir", dir)
	files := filepath.Join(dir, "files")
	writeSet(t, files, map[string]string{
		"fluent-bit/020-linux-os-cpu.conf": "[INPUT]\n    Name cpu\n",
		"alloy/010-a.alloy":                "// a\n",
	})
	writeSet(t, filepath.Join(dir, "shared"), map[string]string{"otel-collector/010-base.yaml": "receivers:\n  nop:\n"})
	out := filepath.Join(dir, "set.json")
	must(t, "config", "-backend", filepath.Join(dir, "backend.json"), "-dir", files, "-shared-dir", filepath.Join(dir, "shared"), "-out", out)
	r := readSet(t, out)
	set, err := verifierFor(t, dir, nil).Verify(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Entries) != 3 || len(r.Manifests) != 2 {
		t.Fatalf("entries %d, manifests %d", len(set.Entries), len(r.Manifests))
	}
}

func TestConfigFaultsAreRefused(t *testing.T) {
	for _, fault := range configFaults {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			must(t, "init", "-dir", dir)
			files := filepath.Join(dir, "files")
			writeSet(t, files, map[string]string{"alloy/010-a.alloy": "// a\n", "fluent-bit/010-b.conf": "x\n"})
			bad := filepath.Join(dir, "bad.json")
			must(t, "config", "-backend", filepath.Join(dir, "backend.json"), "-dir", files, "-out", bad, "-counter", "5", "-fault", fault)
			// The agent has already accepted counter 5.
			seen := &configsync.State{Files: map[string]configsync.SeenFile{},
				Manifests: map[string]configsync.SeenManifest{"acme/web": {Counter: 5}}}
			if _, err := verifierFor(t, dir, seen).Verify(readSet(t, bad)); err == nil {
				t.Fatal("the agent would accept this set")
			}
		})
	}
	if _, err := ctl(t, "config", "-dir", ".", "-fault", "nonsense"); err == nil {
		t.Fatal("unknown fault accepted")
	}
}

func TestConfigRejectsStrayFiles(t *testing.T) {
	dir := t.TempDir()
	must(t, "init", "-dir", dir)
	files := filepath.Join(dir, "files")
	writeSet(t, files, map[string]string{"promtail/010-a.yaml": "x"})
	if _, err := ctl(t, "config", "-backend", filepath.Join(dir, "backend.json"), "-dir", files, "-out", filepath.Join(dir, "s.json")); err == nil {
		t.Fatal("a folder that is no collector was accepted")
	}
}

// serve-sync and configsync.Run together: the collector is a local HTTP server
// that counts the validate, reload and health calls.
func TestServeSyncWithRun(t *testing.T) {
	dir := t.TempDir()
	must(t, "init", "-dir", dir)
	files := filepath.Join(dir, "files")
	writeSet(t, files, map[string]string{"alloy/010-a.alloy": "// a\n"})
	setPath := filepath.Join(dir, "set.json")
	must(t, "config", "-backend", filepath.Join(dir, "backend.json"), "-dir", files, "-out", setPath)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyFile := filepath.Join(dir, "ready")
	logFile := filepath.Join(dir, "requests.jsonl")
	served := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		served <- serveSync(ctx, []string{"-backend", filepath.Join(dir, "backend.json"), "-set", setPath,
			"-addr", "127.0.0.1:0", "-ready-file", readyFile, "-log", logFile}, &out)
	}()
	var addr string
	for i := 0; i < 200 && addr == ""; i++ {
		if b, err := os.ReadFile(readyFile); err == nil {
			addr = string(b)
		} else {
			time.Sleep(25 * time.Millisecond)
		}
	}
	if addr == "" {
		t.Fatal("serve-sync did not start")
	}

	// A client without a certificate is refused.
	pool := x509.NewCertPool()
	b, _ := loadBackend(filepath.Join(dir, "backend.json"))
	pool.AppendCertsFromPEM(b.CACert)
	bare := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	if resp, err := bare.Post("https://"+addr+"/v1/agent/sync", "application/json", strings.NewReader("{}")); err == nil {
		resp.Body.Close()
		t.Fatal("a client with no certificate was served")
	}

	var validates, reloads, healths atomic.Int32
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/validate":
			validates.Add(1)
		case "/reload":
			reloads.Add(1)
		case "/health":
			healths.Add(1)
		}
	}))
	defer collector.Close()

	cfg, err := agent.LoadConfig(filepath.Join(dir, "agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	cs, ok := cfg.ConfigSync()
	if !ok {
		t.Fatal("no sync settings in agent.json")
	}
	cs.Sync.URL = "https://" + addr
	cs.Sync.PollSeconds = 1
	cs.Collectors = map[string]settings.Collector{"alloy": {
		ConfigDir: filepath.Join(dir, "alloy.d"),
		Validate:  settings.Step{URL: collector.URL + "/validate", Method: "POST"},
		Reload:    &settings.Step{URL: collector.URL + "/reload"},
		Health:    settings.Step{URL: collector.URL + "/health"},
	}}
	if err := os.MkdirAll(cs.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- configsync.Run(runCtx, cs) }()

	deadline := time.Now().Add(30 * time.Second)
	for {
		data, _ := os.ReadFile(filepath.Join(cs.Collectors["alloy"].ConfigDir, "010-a.alloy"))
		log, _ := os.ReadFile(logFile)
		// Applied, and the agent has reported the new hash back.
		if string(data) == "// a\n" && strings.Count(string(log), readSet(t, setPath).Hash) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not applied: file %q, log %q", data, log)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if validates.Load() != 1 || reloads.Load() != 1 || healths.Load() == 0 {
		t.Fatalf("validate %d, reload %d, health %d", validates.Load(), reloads.Load(), healths.Load())
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}
