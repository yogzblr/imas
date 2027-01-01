package kube

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"helm.sh/helm/v4/pkg/cli"
)

// Helm's caches are emptied, and their directories are kept.
func TestPurgeCachesEmptiesHelmsCaches(t *testing.T) {
	base := t.TempDir()
	st := &cli.EnvSettings{RepositoryCache: filepath.Join(base, "cache"), ContentCache: filepath.Join(base, "content")}
	for _, d := range []string{st.RepositoryCache, st.ContentCache} {
		if err := os.MkdirAll(filepath.Join(d, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"chart-1.0.0.tgz", "sub/blob"} {
			if err := os.WriteFile(filepath.Join(d, f), []byte("chart bytes"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	(&helmEnv{settings: st}).purgeCaches()
	for _, d := range []string{st.RepositoryCache, st.ContentCache} {
		entries, err := os.ReadDir(d)
		if err != nil || len(entries) != 0 {
			t.Errorf("%s: %v %v", d, entries, err)
		}
	}
	// With no directories set, nothing is touched and nothing fails.
	(&helmEnv{settings: &cli.EnvSettings{}}).purgeCaches()
}

// After a repository chart has been fetched only the sealed archive is left:
// the index, which helm reads by path, is removed.
func TestRepositoryIndexIsRemovedAfterUse(t *testing.T) {
	chart := testChart(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.yaml":
			_, _ = w.Write([]byte("apiVersion: v1\nentries:\n  demo:\n  - {apiVersion: v2, name: demo, version: 1.0.0, urls: ['demo.tgz']}\n"))
		case "/demo.tgz":
			_, _ = w.Write(chart)
		}
	}))
	defer srv.Close()
	old := manifestTransport
	manifestTransport = srv.Client().Transport
	defer func() { manifestTransport = old }()

	dir := t.TempDir()
	if _, err := fetchRepoChart(t.Context(), chartRef{locate: "demo", repoURL: srv.URL, version: "1.0.0"}, dir); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "chart.tgz" {
		t.Fatalf("left in the directory: %v", entries)
	}
	// Also when the chart cannot be fetched.
	dir2 := t.TempDir()
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/index.yaml" {
			_, _ = w.Write([]byte("apiVersion: v1\nentries: {}\n"))
		}
	}))
	defer bad.Close()
	manifestTransport = bad.Client().Transport
	if _, err := fetchRepoChart(t.Context(), chartRef{locate: "demo", repoURL: bad.URL, version: "1.0.0"}, dir2); err == nil {
		t.Fatal("no error")
	}
	if entries, _ := os.ReadDir(dir2); len(entries) != 0 {
		t.Fatalf("left after a failure: %v", entries)
	}
}
