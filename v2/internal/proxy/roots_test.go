package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// testCA makes a CA and returns its PEM and certificate.
func testCA(t *testing.T, name string) ([]byte, *x509.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert
}

func writeFile(t *testing.T, name string, data []byte) string {
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// trusts reports whether a certificate chains to the transport's roots.
func trusts(pool *x509.CertPool, c *x509.Certificate) bool {
	_, err := c.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: time.Now()})
	return err == nil
}

// The pinned pool is widened by the proxy's ca_file in one case only: an https
// proxy with a ca_file. An http proxy with a ca_file is a configuration
// error, and without a ca_file the pool is exactly the pinned one.
func TestProxyCAFileWidensThePinnedRootsOnlyForAnHTTPSProxy(t *testing.T) {
	pinnedPEM, pinnedCert := testCA(t, "pinned")
	proxyPEM, proxyCert := testCA(t, "proxy")
	caFile := writeFile(t, "proxy-ca.pem", proxyPEM)
	pinned := x509.NewCertPool()
	pinned.AppendCertsFromPEM(pinnedPEM)
	newTr := func() *http.Transport {
		return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pinned}}
	}

	t.Run("https proxy with ca_file: added", func(t *testing.T) {
		r, err := Load(&settings.Proxy{URL: "https://proxy.test:8443", CAFile: caFile})
		if err != nil {
			t.Fatal(err)
		}
		tr := newTr()
		r.Apply(tr)
		got := tr.TLSClientConfig.RootCAs
		if !trusts(got, proxyCert) || !trusts(got, pinnedCert) {
			t.Fatal("the pool must hold the pinned CA and the proxy's")
		}
		if trusts(pinned, proxyCert) {
			t.Fatal("the caller's pinned pool itself was changed")
		}
	})
	t.Run("https proxy without ca_file: unchanged", func(t *testing.T) {
		r, err := Load(&settings.Proxy{URL: "https://proxy.test:8443"})
		if err != nil {
			t.Fatal(err)
		}
		tr := newTr()
		r.Apply(tr)
		if tr.TLSClientConfig.RootCAs != pinned || trusts(tr.TLSClientConfig.RootCAs, proxyCert) {
			t.Fatal("the pool is not exactly the pinned one")
		}
	})
	t.Run("http proxy with ca_file: a configuration error", func(t *testing.T) {
		if _, err := Load(&settings.Proxy{URL: "http://proxy.test:3128", CAFile: caFile}); err == nil {
			t.Fatal("accepted")
		}
		if Check(&settings.Proxy{URL: "http://proxy.test:3128", CAFile: caFile}) == nil {
			t.Fatal("Check accepted")
		}
	})
	t.Run("http proxy without ca_file: unchanged", func(t *testing.T) {
		r, err := Load(&settings.Proxy{URL: "http://proxy.test:3128"})
		if err != nil {
			t.Fatal(err)
		}
		tr := newTr()
		r.Apply(tr)
		if tr.TLSClientConfig.RootCAs != pinned {
			t.Fatal("the pool was replaced")
		}
	})
	t.Run("no proxy: unchanged", func(t *testing.T) {
		var r *Resolved
		tr := newTr()
		r.Apply(tr)
		if tr.TLSClientConfig.RootCAs != pinned {
			t.Fatal("the pool was replaced")
		}
	})
	t.Run("a ca_file that holds no certificate is refused", func(t *testing.T) {
		bad := writeFile(t, "bad.pem", []byte("not a certificate"))
		if _, err := Load(&settings.Proxy{URL: "https://proxy.test:8443", CAFile: bad}); err == nil {
			t.Fatal("accepted")
		}
	})
}
