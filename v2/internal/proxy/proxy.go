// Package proxy turns the "proxy" setting into an http.Transport setting and
// into the environment a job's child gets. Without a setting no proxy is used
// and the environment is never consulted.
package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"golang.org/x/net/http/httpproxy"

	"github.com/yogzblr/imas/v2/internal/secfile"
	"github.com/yogzblr/imas/v2/internal/settings"
)

// Resolved is a proxy setting with its credentials read.
type Resolved struct {
	url     *url.URL // with credentials
	noProxy string
	caPEM   []byte
}

// Check reports why p cannot be used, without reading any file.
func Check(p *settings.Proxy) error {
	if p == nil {
		return nil
	}
	u, err := url.Parse(p.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("proxy: url must be http:// or https:// with a host")
	}
	if u.User != nil {
		return errors.New("proxy: the url must not hold credentials; use credentials_file")
	}
	if p.CAFile != "" && u.Scheme != "https" {
		return errors.New("proxy: ca_file is only for an https proxy")
	}
	return nil
}

// Load reads the credentials and CA bundle. A nil p gives a nil Resolved,
// which means no proxy.
func Load(p *settings.Proxy) (*Resolved, error) {
	if p == nil {
		return nil, nil
	}
	if err := Check(p); err != nil {
		return nil, err
	}
	u, _ := url.Parse(p.URL)
	r := &Resolved{url: u, noProxy: p.NoProxy}
	if p.CredentialsFile != "" {
		if err := secfile.Private(p.CredentialsFile); err != nil {
			return nil, fmt.Errorf("proxy credentials: %w", err)
		}
		b, err := os.ReadFile(p.CredentialsFile)
		if err != nil {
			return nil, fmt.Errorf("proxy credentials: %w", err)
		}
		user, pass, ok := strings.Cut(strings.TrimRight(string(b), "\r\n"), ":")
		if !ok || user == "" {
			return nil, errors.New("proxy credentials: want user:password on one line")
		}
		u.User = url.UserPassword(user, pass)
	}
	if p.CAFile != "" {
		pem, err := os.ReadFile(p.CAFile)
		if err != nil {
			return nil, err
		}
		if !x509.NewCertPool().AppendCertsFromPEM(pem) {
			return nil, errors.New("proxy: ca_file holds no certificate")
		}
		r.caPEM = pem
	}
	return r, nil
}

// Secrets are the values to register with a masker: the password, the
// "user:password" pair and the URL with credentials.
func (r *Resolved) Secrets() []string {
	if r == nil || r.url.User == nil {
		return nil
	}
	pw, _ := r.url.User.Password()
	return []string{pw, r.url.User.Username() + ":" + pw, r.url.String()}
}

// Apply sets the proxy on t. A nil r sets no proxy at all.
func (r *Resolved) Apply(t *http.Transport) {
	if r == nil {
		t.Proxy = nil
		return
	}
	s := r.url.String()
	f := (&httpproxy.Config{HTTPProxy: s, HTTPSProxy: s, NoProxy: r.noProxy}).ProxyFunc()
	t.Proxy = func(req *http.Request) (*url.URL, error) { return f(req.URL) }
	if r.caPEM != nil {
		// Go checks an https proxy against the transport's own roots, so the
		// bundle is added to them (contract-H.md notes the consequence).
		if t.TLSClientConfig == nil {
			t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		pool := t.TLSClientConfig.RootCAs
		if pool == nil {
			pool, _ = x509.SystemCertPool()
		} else {
			pool = pool.Clone()
		}
		if pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM(r.caPEM)
		t.TLSClientConfig.RootCAs = pool
	}
}

// Env is what a job's child gets: only the proxy variables.
func (r *Resolved) Env() []string {
	if r == nil {
		return nil
	}
	s := r.url.String()
	return []string{"HTTP_PROXY=" + s, "HTTPS_PROXY=" + s, "http_proxy=" + s, "https_proxy=" + s,
		"NO_PROXY=" + r.noProxy, "no_proxy=" + r.noProxy}
}
