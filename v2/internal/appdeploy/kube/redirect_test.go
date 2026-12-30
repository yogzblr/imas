package kube

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// A manifest download follows only a few redirects and tells the next server
// nothing about the URL it came from.
func TestManifestRedirectsAreBounded(t *testing.T) {
	hits, referer := 0, ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		referer += r.Header.Get("Referer")
		if hits < 100 {
			http.Redirect(w, r, "/next", http.StatusFound)
		}
	}))
	defer srv.Close()
	old := manifestTransport
	manifestTransport = srv.Client().Transport
	defer func() { manifestTransport = old }()
	if _, err := readManifest(t.Context(), registry.Env{Mask: &secret.Masker{}}, srv.URL+"/m.yaml?token=s3cr3t"); err == nil {
		t.Error("an endless redirect was followed to its end")
	}
	if hits > 6 {
		t.Errorf("%d requests", hits)
	}
	if referer != "" {
		t.Errorf("Referer sent: %q", referer)
	}
}
