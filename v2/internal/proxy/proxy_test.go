package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// authProxy is a CONNECT proxy that wants basic authentication and connects
// every tunnel to backend, whatever host was asked for.
func authProxy(t *testing.T, backend, user, pass string) (url string, connects *atomic.Int32) {
	t.Helper()
	connects = new(atomic.Int32)
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Proxy-Authorization") != want {
			w.Header().Set("Proxy-Authenticate", `Basic realm="t"`)
			http.Error(w, "auth", http.StatusProxyAuthRequired)
			return
		}
		connects.Add(1)
		up, err := net.Dial("tcp", backend)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		c, _, _ := w.(http.Hijacker).Hijack()
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		go func() { _, _ = io.Copy(up, c); up.Close() }()
		go func() { _, _ = io.Copy(c, up); c.Close() }()
	}))
	t.Cleanup(srv.Close)
	return srv.URL, connects
}

func creds(t *testing.T, content string) string {
	p := filepath.Join(t.TempDir(), "cred")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func get(t *testing.T, tr *http.Transport, target string) (*http.Response, error) {
	c := &http.Client{Transport: tr}
	return c.Get(target)
}

func TestThroughAuthenticatingProxy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("credential file modes are checked by secfile's own Windows tests")
	}
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hello")) }))
	defer backend.Close()
	pool := x509.NewCertPool()
	pool.AddCert(backend.Certificate())
	purl, connects := authProxy(t, backend.Listener.Addr().String(), "bob", "s3cret:pw")
	_, port, _ := net.SplitHostPort(backend.Listener.Addr().String())
	// A name that is not loopback, or the proxy would be skipped.
	target := "https://target.test:" + port + "/"

	newTr := func() *http.Transport {
		return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com"}}
	}
	// The backend certificate is for 127.0.0.1 and example.com.
	newTr().CloseIdleConnections()

	t.Run("with credentials", func(t *testing.T) {
		r, err := Load(&settings.Proxy{URL: purl, CredentialsFile: creds(t, "bob:s3cret:pw\n")})
		if err != nil {
			t.Fatal(err)
		}
		tr := newTr()
		r.Apply(tr)
		resp, err := get(t, tr, target)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "hello" || connects.Load() != 1 {
			t.Fatalf("body %q, connects %d", b, connects.Load())
		}
	})
	t.Run("wrong credentials are refused", func(t *testing.T) {
		r, err := Load(&settings.Proxy{URL: purl, CredentialsFile: creds(t, "bob:nope")})
		if err != nil {
			t.Fatal(err)
		}
		tr := newTr()
		r.Apply(tr)
		if _, err := get(t, tr, target); err == nil {
			t.Fatal("the proxy let it through")
		}
		if connects.Load() != 1 {
			t.Fatal("a tunnel was made")
		}
	})
	t.Run("no_proxy goes direct", func(t *testing.T) {
		r, err := Load(&settings.Proxy{URL: purl, NoProxy: "target.test"})
		if err != nil {
			t.Fatal(err)
		}
		tr := newTr()
		r.Apply(tr)
		req, _ := http.NewRequest("GET", target, nil)
		u, err := tr.Proxy(req)
		if err != nil || u != nil {
			t.Fatalf("proxy %v, %v for a no_proxy host", u, err)
		}
	})
	t.Run("without a setting the environment is ignored", func(t *testing.T) {
		t.Setenv("HTTPS_PROXY", purl)
		var r *Resolved
		tr := &http.Transport{Proxy: http.ProxyFromEnvironment}
		r.Apply(tr)
		if tr.Proxy != nil {
			t.Fatal("a proxy is set")
		}
	})
}

func TestSecretsAndEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see above")
	}
	r, err := Load(&settings.Proxy{URL: "http://proxy.test:3128", NoProxy: "a.test", CredentialsFile: creds(t, "u:p@ss")})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(r.Secrets(), "|")
	if !strings.Contains(got, "p@ss") {
		t.Fatalf("password not listed for masking: %v", r.Secrets())
	}
	env := strings.Join(r.Env(), "\n")
	for _, k := range []string{"HTTPS_PROXY=", "https_proxy=", "NO_PROXY=a.test"} {
		if !strings.Contains(env, k) {
			t.Errorf("env lacks %s", k)
		}
	}
	for _, e := range r.Env() {
		if !strings.Contains(strings.ToLower(e), "proxy") {
			t.Errorf("not a proxy variable: %s", e)
		}
	}
}

func TestCheck(t *testing.T) {
	for _, p := range []settings.Proxy{
		{URL: ""}, {URL: "ftp://x"}, {URL: "http://u:p@x"}, {URL: "http://x", CAFile: "ca.pem"},
	} {
		if Check(&p) == nil {
			t.Errorf("%+v was accepted", p)
		}
	}
	if Check(nil) != nil || Check(&settings.Proxy{URL: "https://p.test:8443"}) != nil {
		t.Error("a good setting was refused")
	}
}
