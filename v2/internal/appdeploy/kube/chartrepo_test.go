package kube

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testChart(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	y := "apiVersion: v2\nname: demo\nversion: 1.0.0\n"
	if err := tw.WriteHeader(&tar.Header{Name: "demo/Chart.yaml", Mode: 0o644, Size: int64(len(y))}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte(y))
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

// A chart repository cannot send the download to plain HTTP, and a chart that
// does not match the index's digest is refused.
func TestRepositoryChartDownload(t *testing.T) {
	chart := testChart(t)
	sum := sha256.Sum256(chart)
	good := hex.EncodeToString(sum[:])
	plainHits := 0
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainHits++
		w.Write(chart)
	}))
	defer plain.Close()
	var chartURL, digest string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.yaml":
			w.Write([]byte("apiVersion: v1\nentries:\n  demo:\n  - {apiVersion: v2, name: demo, version: 1.0.0, digest: '" + digest + "', urls: ['" + chartURL + "']}\n"))
		case "/demo.tgz":
			w.Write(chart)
		case "/moved.tgz":
			http.Redirect(w, r, plain.URL+"/demo.tgz", http.StatusFound)
		}
	}))
	defer srv.Close()
	old := manifestTransport
	manifestTransport = srv.Client().Transport
	defer func() { manifestTransport = old }()

	for name, tc := range map[string]struct{ url, digest, err string }{
		"relative":       {url: "demo.tgz", digest: good},
		"no digest":      {url: srv.URL + "/demo.tgz"},
		"wrong digest":   {url: "demo.tgz", digest: strings.Repeat("0", 64), err: "digest"},
		"plain URL":      {url: plain.URL + "/demo.tgz", digest: good, err: "https"},
		"plain redirect": {url: "moved.tgz", digest: good, err: "non-https"},
	} {
		chartURL, digest = tc.url, tc.digest
		_, err := fetchRepoChart(t.Context(), chartRef{locate: "demo", repoURL: srv.URL, version: "1.0.0"}, t.TempDir())
		if (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if plainHits != 0 {
		t.Errorf("the plain HTTP server was called %d times", plainHits)
	}
}

// loadChart takes a repository chart through fetchRepoChart, not helm's
// downloader.
func TestLoadChartRefusesAPlainHTTPChartURL(t *testing.T) {
	plainHits := 0
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { plainHits++ }))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("apiVersion: v1\nentries:\n  demo:\n  - {apiVersion: v2, name: demo, version: 1.0.0, urls: ['" + plain.URL + "/demo.tgz']}\n"))
	}))
	defer srv.Close()
	old := manifestTransport
	manifestTransport = srv.Client().Transport
	defer func() { manifestTransport = old }()
	env, _ := testEnv(t)
	he, err := realHelmConnect(env, "apiVersion: v1\nkind: Config\ncurrent-context: c\ncontexts: [{name: c, context: {cluster: c}}]\nclusters: [{name: c, cluster: {server: 'https://127.0.0.1:1'}}]\n", "default")
	if err != nil {
		t.Fatal(err)
	}
	_, err = he.loadChart(t.Context(), chartRef{locate: "demo", repoURL: srv.URL, version: "1.0.0"})
	if err == nil || !strings.Contains(err.Error(), "only https") {
		t.Errorf("err = %v", err)
	}
	if plainHits != 0 {
		t.Error("the chart was fetched over plain HTTP")
	}
}
