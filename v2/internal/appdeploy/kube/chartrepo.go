package kube

import (
	"context"
	"crypto/sha256"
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

	"github.com/yogzblr/imas/v2/internal/jobcrypt"
	repo "helm.sh/helm/v4/pkg/repo/v1"
)

const (
	maxIndex = 50 << 20
	maxChart = 100 << 20
)

// fetchRepoChart downloads a chart from a chart repository into dir and
// returns its path. It does not use helm's downloader, which follows the index
// to plain HTTP and does not check the index's digest.
func fetchRepoChart(ctx context.Context, ref chartRef, dir string) (string, error) {
	indexURL, err := url.JoinPath(ref.repoURL, "index.yaml")
	if err != nil {
		return "", errors.New("repo_url is not a URL")
	}
	indexFile := filepath.Join(dir, "index.yaml")
	// helm reads the index by path, so it is in clear; it is gone as soon as
	// it has been read.
	defer os.Remove(indexFile)
	if _, err := fetchHTTPS(ctx, indexURL, indexFile, maxIndex, false); err != nil {
		return "", fmt.Errorf("repository index: %w", err)
	}
	index, err := repo.LoadIndexFile(indexFile)
	if err != nil {
		return "", errors.New("the repository index cannot be read")
	}
	cv, err := index.Get(ref.locate, ref.version)
	if err != nil || strings.TrimPrefix(cv.Version, "v") != strings.TrimPrefix(ref.version, "v") {
		return "", fmt.Errorf("the repository has no version %s of this chart", ref.version)
	}
	if len(cv.URLs) == 0 {
		return "", errors.New("the repository index gives no URL for the chart")
	}
	chartURL, err := repo.ResolveReferenceURL(ref.repoURL, cv.URLs[0])
	if err != nil {
		return "", errors.New("the repository index gives a bad chart URL")
	}
	path := filepath.Join(dir, "chart.tgz")
	sum, err := fetchHTTPS(ctx, chartURL, path, maxChart, true)
	if err != nil {
		return "", err
	}
	if want := strings.TrimPrefix(cv.Digest, "sha256:"); want != "" && !strings.EqualFold(want, sum) {
		return "", errors.New("the chart does not match the digest in the repository index")
	}
	return path, nil
}

// fetchHTTPS writes what src holds to path and returns its sha256. With seal
// the file is encrypted under the job's key (internal/jobcrypt) and only this
// process can read it back; without, it is a file that helm reads by path.
// Errors do not quote the URL, which may hold credentials.
func fetchHTTPS(ctx context.Context, src, path string, limit int64, seal bool) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return "", errors.New("bad URL")
	}
	if req.URL.Scheme != "https" {
		return "", errors.New("only https URLs are allowed")
	}
	resp, err := httpsClient(5 * time.Minute).Do(req)
	if err != nil {
		return "", fmt.Errorf("download failed: %s", urlErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download returned status %d", resp.StatusCode)
	}
	if seal {
		_ = os.Remove(path)
		sum, n, err := jobcrypt.WriteFile(path, io.LimitReader(resp.Body, limit+1), limit+1)
		switch {
		case err != nil:
			return "", errors.New("download failed")
		case n > limit:
			_ = os.Remove(path)
			return "", errors.New("download is too large")
		}
		return sum, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", errors.New("cannot write the download")
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
		return "", errors.New("download failed")
	case n > limit:
		return "", errors.New("download is too large")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
