package kube

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/yogzblr/imas/v2/internal/jobcrypt"
)

// The chart archive the agent downloads is written encrypted and is read back
// by the agent itself.
func TestDownloadedChartIsSealedOnDisk(t *testing.T) {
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

	path, err := fetchRepoChart(t.Context(), chartRef{locate: "demo", repoURL: srv.URL, version: "1.0.0"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, chart[:20]) || bytes.Contains(raw, []byte("Chart.yaml")) {
		t.Fatal("the chart is on disk in clear")
	}
	got, err := jobcrypt.ReadFile(path, maxChart)
	if err != nil || !bytes.Equal(got, chart) {
		t.Fatalf("read back: %v", err)
	}
}
