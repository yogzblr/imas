package appdeploy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"

	"github.com/yogzblr/imas/v2/internal/appdeploy/safearc"
)

// BundleSpec is payload.bundle: exactly one source, always pinned.
type BundleSpec struct {
	Inline string `json:"inline,omitempty"`
	URL    string `json:"url,omitempty"`
	Git    string `json:"git,omitempty"`
	Commit string `json:"commit,omitempty"`
	OCI    string `json:"oci,omitempty"`
}

const (
	maxInline   = 5_000_000
	maxDownload = 128 << 20
	maxLayer    = 128 << 20
	layerType   = "application/vnd.oci.image.layer.v1.tar+gzip"
)

// Fetcher gets a bundle and unpacks it. The zero value uses the system roots
// and the default transport.
type Fetcher struct {
	// HTTP is used for url bundles and for registries.
	HTTP *http.Client
	// plainHTTP lets tests talk to a local registry without TLS.
	plainHTTP bool
}

func (f *Fetcher) client() *http.Client {
	c := f.HTTP
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Minute}
	}
	// Never follow a redirect to a plain-text address, and never carry
	// anything along: the request holds no credentials to begin with.
	cc := *c
	cc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" && !f.plainHTTP {
			return errors.New("redirect to a URL that is not https")
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}
	return &cc
}

// Unpack puts the bundle into dest (an existing, empty directory) and returns
// the directory that holds manifest.yaml. wantSHA is the pin for inline and
// url bundles.
func (f *Fetcher) Unpack(ctx context.Context, b BundleSpec, wantSHA, dest string) (string, error) {
	sources := 0
	for _, s := range []string{b.Inline, b.URL, b.Git, b.OCI} {
		if s != "" {
			sources++
		}
	}
	if sources != 1 {
		return "", errors.New("appdeploy: bundle: exactly one source is required")
	}
	var data []byte
	var err error
	switch {
	case b.Inline != "":
		data, err = f.inline(b.Inline, wantSHA)
	case b.URL != "":
		data, err = f.download(ctx, b.URL, wantSHA)
	case b.OCI != "":
		data, err = f.oci(ctx, b.OCI)
	case b.Git != "":
		if err := f.git(ctx, b.Git, b.Commit, dest); err != nil {
			return "", err
		}
		return findManifestDir(dest)
	}
	if err != nil {
		return "", err
	}
	if err := safearc.Extract(data, safearc.TarGz, dest, safearc.Options{}); err != nil {
		return "", fmt.Errorf("appdeploy: bundle: %w", err)
	}
	return findManifestDir(dest)
}

func pinned(data []byte, want string) error {
	if len(want) != 64 {
		return errors.New("appdeploy: bundle: sha256 is required")
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(want))) != 1 {
		return errors.New("appdeploy: bundle: sha256 does not match")
	}
	return nil
}

func (f *Fetcher) inline(b64, want string) ([]byte, error) {
	if base64.StdEncoding.DecodedLen(len(b64)) > maxInline+3 {
		return nil, errors.New("appdeploy: bundle: inline bundle is too large")
	}
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New("appdeploy: bundle: inline bundle is not base64")
	}
	return data, pinned(data, want)
}

// download reads a https URL with no credentials and checks the pin before
// anything is unpacked.
func (f *Fetcher) download(ctx context.Context, url, want string) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") && !f.plainHTTP {
		return nil, errors.New("appdeploy: bundle: url must be https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, errors.New("appdeploy: bundle: bad url")
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return nil, errors.New("appdeploy: bundle: download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("appdeploy: bundle: download returned status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		return nil, errors.New("appdeploy: bundle: download failed")
	}
	if len(data) > maxDownload {
		return nil, errors.New("appdeploy: bundle: download is too large")
	}
	return data, pinned(data, want)
}

// findManifestDir accepts manifest.yaml at the root or inside one wrapper
// directory.
func findManifestDir(dir string) (string, error) {
	if _, err := os.Lstat(filepath.Join(dir, "manifest.yaml")); err == nil {
		return dir, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	if len(entries) == 1 && entries[0].IsDir() {
		inner := filepath.Join(dir, entries[0].Name())
		if _, err := os.Lstat(filepath.Join(inner, "manifest.yaml")); err == nil {
			return inner, nil
		}
	}
	return "", errors.New("appdeploy: bundle: no manifest.yaml at the root or in one wrapper directory")
}

// git fetches exactly one commit. The commit is a full hash, so the content is
// fixed whatever the server says.
func (f *Fetcher) git(ctx context.Context, url, commit, dest string) error {
	if !strings.HasPrefix(url, "https://") && !f.plainHTTP {
		return errors.New("appdeploy: bundle: git url must be https")
	}
	if len(commit) != 40 && len(commit) != 64 {
		return errors.New("appdeploy: bundle: git commit must be a full hash")
	}
	if !plumbing.IsHash(commit) {
		return errors.New("appdeploy: bundle: git commit is not a hash")
	}
	hash := plumbing.NewHash(commit)
	repo, err := git.PlainInit(dest, false)
	if err != nil {
		return errors.New("appdeploy: bundle: git: cannot start")
	}
	if _, err := repo.CreateRemote(&gitconfig.RemoteConfig{Name: "origin", URLs: []string{url}}); err != nil {
		return errors.New("appdeploy: bundle: git: bad url")
	}
	pin := gitconfig.RefSpec("+" + commit + ":refs/imas/pin")
	err = repo.FetchContext(ctx, &git.FetchOptions{RemoteName: "origin", RefSpecs: []gitconfig.RefSpec{pin}, Depth: 1, Tags: git.NoTags})
	if err != nil && !errors.Is(err, git.NoErrAlreadyUpToDate) {
		// A server may refuse to serve a commit by hash; take the branches.
		err = repo.FetchContext(ctx, &git.FetchOptions{RemoteName: "origin", RefSpecs: []gitconfig.RefSpec{"+refs/heads/*:refs/imas/heads/*"}, Tags: git.NoTags})
		if err != nil && !errors.Is(err, git.NoErrAlreadyUpToDate) {
			return errors.New("appdeploy: bundle: git: fetch failed")
		}
	}
	if _, err := repo.CommitObject(hash); err != nil {
		return errors.New("appdeploy: bundle: git: the commit is not in the repository")
	}
	wt, err := repo.Worktree()
	if err != nil {
		return err
	}
	if err := wt.Checkout(&git.CheckoutOptions{Hash: hash, Force: true}); err != nil {
		return errors.New("appdeploy: bundle: git: checkout failed")
	}
	head, err := repo.Head()
	if err != nil || head.Hash() != hash {
		return errors.New("appdeploy: bundle: git: checked out a different commit")
	}
	if err := os.RemoveAll(filepath.Join(dest, ".git")); err != nil {
		return err
	}
	if err := safearc.CheckTree(dest); err != nil {
		return fmt.Errorf("appdeploy: bundle: %w", err)
	}
	return nil
}

// oci reads one tar.gz layer from an image or artifact named by digest. Access
// is anonymous.
func (f *Fetcher) oci(ctx context.Context, ref string) ([]byte, error) {
	name, dgst, ok := strings.Cut(ref, "@")
	if !ok {
		return nil, errors.New("appdeploy: bundle: oci reference needs @sha256:")
	}
	d, err := digest.Parse(dgst)
	if err != nil || d.Algorithm() != digest.SHA256 {
		return nil, errors.New("appdeploy: bundle: oci digest is not sha256")
	}
	repo, err := remote.NewRepository(name)
	if err != nil {
		return nil, errors.New("appdeploy: bundle: bad oci reference")
	}
	repo.PlainHTTP = f.plainHTTP
	repo.Client = &auth.Client{Client: f.client(), Cache: auth.NewCache()}
	desc, rc, err := repo.Manifests().FetchReference(ctx, d.String())
	if err != nil {
		return nil, errors.New("appdeploy: bundle: oci: cannot fetch the manifest")
	}
	defer rc.Close()
	if desc.Digest != d {
		return nil, errors.New("appdeploy: bundle: oci: digest mismatch")
	}
	raw, err := content.ReadAll(io.LimitReader(rc, 1<<20), desc)
	if err != nil {
		return nil, errors.New("appdeploy: bundle: oci: the manifest does not match its digest")
	}
	var m ocispec.Manifest
	if err := json.Unmarshal(raw, &m); err != nil || len(m.Layers) != 1 {
		return nil, errors.New("appdeploy: bundle: oci: expected one layer")
	}
	layer := m.Layers[0]
	if layer.MediaType != layerType {
		return nil, errors.New("appdeploy: bundle: oci: the layer is not a tar.gz")
	}
	if layer.Size < 0 || layer.Size > maxLayer {
		return nil, errors.New("appdeploy: bundle: oci: the layer is too large")
	}
	blob, err := repo.Blobs().Fetch(ctx, layer)
	if err != nil {
		return nil, errors.New("appdeploy: bundle: oci: cannot fetch the layer")
	}
	defer blob.Close()
	data, err := content.ReadAll(blob, layer)
	if err != nil {
		return nil, errors.New("appdeploy: bundle: oci: the layer does not match its digest")
	}
	return bytes.Clone(data), nil
}
