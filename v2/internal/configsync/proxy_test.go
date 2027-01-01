//go:build !windows

package configsync

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// A sync through a local proxy that wants a password. The server is reached
// under a name that is not loopback, because loopback is never proxied.
func TestSyncThroughAuthenticatingProxy(t *testing.T) {
	e := newEnv(t)
	e.srv.serve(e.set(1, nil, []Source{src("fluent-bit", "010-a.conf", "a\n", 1)}))
	backend := e.srv.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(backend)

	var tunnels, refused atomic.Int32
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:pw-1"))
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "sync.test:"+port {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		if r.Header.Get("Proxy-Authorization") != want {
			refused.Add(1)
			http.Error(w, "auth", http.StatusProxyAuthRequired)
			return
		}
		tunnels.Add(1)
		up, err := net.Dial("tcp", backend)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		c, _, _ := w.(http.Hijacker).Hijack()
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
		go func() { _, _ = io.Copy(up, c); up.Close() }()
		go func() { _, _ = io.Copy(c, up); c.Close() }()
	}))
	defer px.Close()

	cred := filepath.Join(t.TempDir(), "cred")
	if err := os.WriteFile(cred, []byte("bob:pw-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.cfg.Sync.URL = "https://sync.test:" + port
	e.cfg.Proxy = &settings.Proxy{URL: px.URL, CredentialsFile: cred}
	applied, err := e.once(e.syncer())
	if err != nil || !applied || tunnels.Load() != 1 {
		t.Fatalf("applied=%v err=%v tunnels=%d", applied, err, tunnels.Load())
	}

	// Wrong password: the proxy refuses and the sync fails, it does not go
	// around the proxy.
	bad := filepath.Join(t.TempDir(), "bad")
	if err := os.WriteFile(bad, []byte("bob:wrong"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.cfg.Proxy = &settings.Proxy{URL: px.URL, CredentialsFile: bad}
	if _, err := e.once(e.syncer()); err == nil || refused.Load() == 0 {
		t.Fatalf("err=%v refused=%d", err, refused.Load())
	}

	// No proxy setting: the name cannot be resolved, and no proxy is asked.
	t.Setenv("HTTPS_PROXY", px.URL)
	e.cfg.Proxy = nil
	before := tunnels.Load() + refused.Load()
	if _, err := e.once(e.syncer()); err == nil || tunnels.Load()+refused.Load() != before {
		t.Fatalf("err=%v: the environment proxy was used", err)
	}
}
