package localact

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

type downloadArgs struct {
	URL        string            `json:"url"`
	Dest       string            `json:"dest"`
	Checksum   string            `json:"checksum,omitempty"`
	Executable bool              `json:"executable,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
}

const maxDownloadBytes = 4 << 30

// transport is nil, the default transport with the system roots, except in
// tests, which point it at a server with its own certificate.
var transport http.RoundTripper

func init() { register("download", []string{"url", "dest"}, runDownload) }

func runDownload(ctx context.Context, env registry.Env, a downloadArgs) (registry.Output, error) {
	u, err := url.Parse(a.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return registry.Output{}, errors.New("download: url must be https")
	}
	if u.User != nil {
		return registry.Output{}, errors.New("download: url must not hold credentials")
	}
	for _, v := range a.Headers {
		env.Mask.Add(v)
	}
	var h hash.Hash
	var want string
	if a.Checksum != "" {
		algo, sum, ok := strings.Cut(a.Checksum, ":")
		switch {
		case !ok:
			return registry.Output{}, errors.New("download: checksum must be sha256:<hex> or sha512:<hex>")
		case algo == "sha256" && len(sum) == 64:
			h = sha256.New()
		case algo == "sha512" && len(sum) == 128:
			h = sha512.New()
		default:
			return registry.Output{}, errors.New("download: checksum must be sha256:<hex> or sha512:<hex>")
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return registry.Output{}, errors.New("download: checksum is not hex")
		}
		want = strings.ToLower(sum)
	} else {
		h = sha256.New()
	}
	dest, err := writeTo(env, a.Dest)
	if err != nil {
		return registry.Output{}, fmt.Errorf("download: dest: %w", err)
	}

	client := &http.Client{Transport: transport, Timeout: 0, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("redirect to a URL that is not https")
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if req.URL.Host != via[0].URL.Host {
			// Nothing of ours goes to another host.
			for k := range req.Header {
				delete(req.Header, k)
			}
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return registry.Output{}, errors.New("download: bad url")
	}
	for k, v := range a.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return registry.Output{}, ctx.Err()
		}
		return registry.Output{}, errors.New("download: request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return registry.Output{}, fmt.Errorf("download: status %d", resp.StatusCode)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return registry.Output{}, fmt.Errorf("download: %w", errPath(err))
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".imas-download-*")
	if err != nil {
		return registry.Output{}, fmt.Errorf("download: %w", errPath(err))
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxDownloadBytes+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	switch {
	case ctx.Err() != nil:
		return registry.Output{}, ctx.Err()
	case err != nil:
		return registry.Output{}, errors.New("download: transfer failed")
	case n > maxDownloadBytes:
		return registry.Output{}, errors.New("download: file is too large")
	}
	got := hex.EncodeToString(h.Sum(nil))
	if want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return registry.Output{}, errors.New("download: checksum does not match")
	}
	mode := os.FileMode(0o644)
	if a.Executable {
		mode = 0o755
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil && !isWindows() {
		return registry.Output{}, fmt.Errorf("download: %w", errPath(err))
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		return registry.Output{}, fmt.Errorf("download: %w", errPath(err))
	}
	return jsonOutput(map[string]any{"dest": dest, "bytes": n, "sha256": got})
}

// errPath is the error of a file operation. The path stays in it: paths are
// not secrets, and a failure without one is hard to act on. The engine masks
// secrets in every error anyway.
func errPath(err error) error { return err }
