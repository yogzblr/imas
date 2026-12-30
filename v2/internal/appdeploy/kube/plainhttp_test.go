package kube

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// Nothing is sent to a cluster over plain HTTP.
func TestKubeconfigServerMustBeHTTPS(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "s.yaml"), []byte("apiVersion: v1\nkind: Secret\nmetadata: {name: s}\nstringData: {pw: on-the-wire}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, server := range []string{srv.URL, strings.TrimPrefix(srv.URL, "http://"), "HTTP://example.com", ""} {
		kc := "apiVersion: v1\nkind: Config\ncurrent-context: c\ncontexts: [{name: c, context: {cluster: c}}]\nclusters: [{name: c, cluster: {server: '" + server + "'}}]\n"
		env := registry.Env{ManifestDir: dir, Mask: &secret.Masker{}}
		if _, err := loadKubeconfig(env, kc); err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("server %q: %v", server, err)
		}
		_, _ = runApply(t.Context(), env, map[string]any{"kubeconfig": kc, "manifests": []any{"s.yaml"}})
	}
	if hits != 0 {
		t.Errorf("the plain HTTP server was called %d times", hits)
	}
}
