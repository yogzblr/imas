package updater

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yogzblr/imas/v2/internal/proxy"
)

// maxBinary caps what is read from a repository.
const maxBinary = 1 << 30

// binaryName is the file name of the agent in the repository and on disk.
func binaryName(goos string) string {
	if goos == "windows" {
		return "agent.exe"
	}
	return "agent"
}

// repoPath is the place of a binary below the repository root:
// agent/<version>/<os>-<arch>/agent[.exe]. Every part has been validated: the
// version by its pattern and the platform by being the running one.
func repoPath(c Component) []string {
	return []string{c.Component, c.Version, c.OS + "-" + c.Arch, binaryName(c.OS)}
}

// fetch copies the component's binary from the repository to dst and checks its
// SHA-256 while copying. dst is removed again if anything is wrong.
func (u *Updater) fetch(ctx context.Context, c Component, dst string) (err error) {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(dst)
		}
	}()
	src, err := u.open(ctx, c)
	if err != nil {
		return err
	}
	defer src.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(src, maxBinary+1))
	if err != nil {
		return fmt.Errorf("read %s: %w", c.Component, err)
	}
	if n > maxBinary {
		return errors.New("binary is over the size limit")
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != c.SHA256 {
		return fmt.Errorf("sha256 of the %s binary does not match the manifest", c.Component)
	}
	return f.Sync()
}

func (u *Updater) open(ctx context.Context, c Component) (io.ReadCloser, error) {
	parts := repoPath(c)
	repo := u.Cfg.Repository
	if strings.HasPrefix(repo, "https://") {
		return u.openHTTPS(ctx, repo, parts)
	}
	p := filepath.Join(append([]string{repo}, parts...)...)
	info, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("repository entry %s is not a regular file", strings.Join(parts, "/"))
	}
	return os.Open(p)
}

func (u *Updater) openHTTPS(ctx context.Context, base string, parts []string) (io.ReadCloser, error) {
	target, err := url.JoinPath(base, parts...)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if u.Cfg.CAFile != "" {
		pem, err := os.ReadFile(u.Cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_file holds no certificate")
		}
		tc.RootCAs = pool
	}
	tr := &http.Transport{TLSClientConfig: tc}
	px, err := proxy.Load(u.Cfg.Proxy)
	if err != nil {
		return nil, err
	}
	px.Apply(tr) // none without a setting: the environment is not read
	origin, _ := url.Parse(base)
	client := &http.Client{
		Timeout:   30 * time.Minute,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 || req.URL.Scheme != "https" || req.URL.Host != origin.Host {
				return errors.New("redirect leaves the repository")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("repository: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("repository answered %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// RepoPath is where a component's binary lives below a repository root, as path
// segments. jobctl uses it to build a test repository.
func RepoPath(c Component) []string { return repoPath(c) }
