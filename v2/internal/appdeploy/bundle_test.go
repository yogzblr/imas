package appdeploy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
)

type tarEntry struct {
	name, body, link string
	typ              byte
}

func makeTarGz(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Linkname: e.link}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

const okManifest = "name: b\nversion: 1\nworkflows: {main: main.yaml}\n"
const okWorkflow = "name: b\njobs:\n  - {name: A, steps: [{name: s, uses: t-echo, with: {text: hi}}]}\n"

func goodBundle(t *testing.T) []byte {
	return makeTarGz(t, tarEntry{name: "manifest.yaml", body: okManifest}, tarEntry{name: "main.yaml", body: okWorkflow})
}

func unpack(t *testing.T, f *Fetcher, b BundleSpec, sum string) (string, error) {
	t.Helper()
	dest := t.TempDir()
	return f.Unpack(context.Background(), b, sum, dest)
}

func TestInlineBundle(t *testing.T) {
	data := goodBundle(t)
	b64 := base64.StdEncoding.EncodeToString(data)
	if dir, err := unpack(t, &Fetcher{}, BundleSpec{Inline: b64}, sha(data)); err != nil {
		t.Fatal(err)
	} else if _, err := os.Stat(filepath.Join(dir, "manifest.yaml")); err != nil {
		t.Fatal(err)
	}
	for name, sum := range map[string]string{
		"wrong sha":    strings.Repeat("0", 64),
		"missing sha":  "",
		"short sha":    "abc",
		"other bundle": sha([]byte("other")),
	} {
		if _, err := unpack(t, &Fetcher{}, BundleSpec{Inline: b64}, sum); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := unpack(t, &Fetcher{}, BundleSpec{Inline: "!!!"}, sha(data)); err == nil {
		t.Error("bad base64 accepted")
	}
}

// A wrong hash must stop the bundle before anything is unpacked.
func TestWrongShaUnpacksNothing(t *testing.T) {
	data := goodBundle(t)
	dest := t.TempDir()
	_, err := (&Fetcher{}).Unpack(context.Background(), BundleSpec{Inline: base64.StdEncoding.EncodeToString(data)}, strings.Repeat("a", 64), dest)
	if err == nil {
		t.Fatal("accepted")
	}
	if entries, _ := os.ReadDir(dest); len(entries) != 0 {
		t.Fatalf("unpacked %d entries", len(entries))
	}
}

func TestHostileBundlesRefused(t *testing.T) {
	cases := map[string][]tarEntry{
		"tar-slip":     {{name: "manifest.yaml", body: okManifest}, {name: "../evil", body: "x"}},
		"absolute":     {{name: "manifest.yaml", body: okManifest}, {name: "/tmp/evil", body: "x"}},
		"symlink":      {{name: "manifest.yaml", body: okManifest}, {name: "l", typ: tar.TypeSymlink, link: "manifest.yaml"}},
		"symlink out":  {{name: "manifest.yaml", body: okManifest}, {name: "l", typ: tar.TypeSymlink, link: "../../etc"}},
		"hardlink":     {{name: "manifest.yaml", body: okManifest}, {name: "h", typ: tar.TypeLink, link: "manifest.yaml"}},
		"no manifest":  {{name: "main.yaml", body: okWorkflow}},
		"two wrappers": {{name: "a/manifest.yaml", body: okManifest}, {name: "b/x", body: "x"}},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dest := filepath.Join(parent, "d")
			_ = os.Mkdir(dest, 0o755)
			data := makeTarGz(t, entries...)
			_, err := (&Fetcher{}).Unpack(context.Background(), BundleSpec{Inline: base64.StdEncoding.EncodeToString(data)}, sha(data), dest)
			if err == nil {
				t.Fatal("accepted")
			}
			for _, p := range []string{filepath.Join(parent, "evil"), "/tmp/evil"} {
				if _, serr := os.Stat(p); serr == nil {
					t.Fatalf("wrote %s", p)
				}
			}
		})
	}
}

func TestWrapperDirectoryAccepted(t *testing.T) {
	data := makeTarGz(t, tarEntry{name: "app/manifest.yaml", body: okManifest}, tarEntry{name: "app/main.yaml", body: okWorkflow})
	dir, err := unpack(t, &Fetcher{}, BundleSpec{Inline: base64.StdEncoding.EncodeToString(data)}, sha(data))
	if err != nil || filepath.Base(dir) != "app" {
		t.Fatalf("%q, %v", dir, err)
	}
}

func TestExactlyOneSource(t *testing.T) {
	if _, err := unpack(t, &Fetcher{}, BundleSpec{}, ""); err == nil {
		t.Fatal("no source accepted")
	}
	if _, err := unpack(t, &Fetcher{}, BundleSpec{Inline: "eA==", URL: "https://x/y"}, strings.Repeat("a", 64)); err == nil {
		t.Fatal("two sources accepted")
	}
}

func TestURLBundle(t *testing.T) {
	data := goodBundle(t)
	var hits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("the request carried credentials")
		}
		switch r.URL.Path {
		case "/b.tgz":
			_, _ = w.Write(data)
		case "/redirect":
			http.Redirect(w, r, "http://example.invalid/b.tgz", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := &Fetcher{HTTP: srv.Client()}
	if _, err := unpack(t, f, BundleSpec{URL: srv.URL + "/b.tgz"}, sha(data)); err != nil {
		t.Fatal(err)
	}
	if _, err := unpack(t, f, BundleSpec{URL: srv.URL + "/b.tgz"}, strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong sha accepted")
	}
	if _, err := unpack(t, f, BundleSpec{URL: srv.URL + "/b.tgz"}, ""); err == nil {
		t.Fatal("missing sha accepted")
	}
	if _, err := unpack(t, f, BundleSpec{URL: srv.URL + "/missing"}, sha(data)); err == nil {
		t.Fatal("404 accepted")
	}
	if _, err := unpack(t, f, BundleSpec{URL: srv.URL + "/redirect"}, sha(data)); err == nil {
		t.Fatal("redirect to http accepted")
	}
	if _, err := unpack(t, &Fetcher{}, BundleSpec{URL: "http://example.com/b.tgz"}, sha(data)); err == nil {
		t.Fatal("plain http accepted")
	}
}

func TestGitBundlePinnedByCommit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("the git binary is needed for go-git's local transport in this test: ", err)
	}
	repoDir := t.TempDir()
	repo, err := git.PlainInit(repoDir, false)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(repoDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wt, _ := repo.Worktree()
	commit := func(msg string) string {
		if _, err := wt.Add("."); err != nil {
			t.Fatal(err)
		}
		h, err := wt.Commit(msg, &git.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.invalid", When: time.Unix(1_700_000_000, 0)}})
		if err != nil {
			t.Fatal(err)
		}
		return h.String()
	}
	write("manifest.yaml", okManifest)
	write("main.yaml", okWorkflow)
	first := commit("one")
	write("main.yaml", strings.Replace(okWorkflow, "hi", "second", 1))
	second := commit("two")

	f := &Fetcher{plainHTTP: true} // a local path stands in for the https URL
	dir, err := unpack(t, f, BundleSpec{Git: fileURL(repoDir), Commit: first}, "")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "main.yaml"))
	if !strings.Contains(string(got), "hi") || strings.Contains(string(got), "second") {
		t.Fatalf("the pinned commit was not the one checked out:\n%s", got)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		t.Fatal(".git was left in the bundle")
	}
	dir, err = unpack(t, f, BundleSpec{Git: fileURL(repoDir), Commit: second}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "main.yaml")); !strings.Contains(string(got), "second") {
		t.Fatalf("%s", got)
	}
	for name, c := range map[string]string{"branch name": "master", "short": first[:7], "unknown": strings.Repeat("1", 40), "empty": ""} {
		if _, err := unpack(t, f, BundleSpec{Git: fileURL(repoDir), Commit: c}, ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Without the test flag a path is not a https URL.
	if _, err := unpack(t, &Fetcher{}, BundleSpec{Git: fileURL(repoDir), Commit: first}, ""); err == nil {
		t.Fatal("non-https git URL accepted")
	}
}

// fakeRegistry serves one manifest and its blobs over plain HTTP.
func fakeRegistry(t *testing.T, layer []byte, mediaType string) (host string, manifestDigest string) {
	t.Helper()
	ld := digest.FromBytes(layer)
	cfg := []byte("{}")
	cd := digest.FromBytes(cfg)
	m := ocispec.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: ocispec.MediaTypeImageManifest,
		Config:    ocispec.Descriptor{MediaType: "application/vnd.oci.empty.v1+json", Digest: cd, Size: int64(len(cfg))},
		Layers:    []ocispec.Descriptor{{MediaType: mediaType, Digest: ld, Size: int64(len(layer))}},
	}
	mb, _ := json.Marshal(m)
	md := digest.FromBytes(mb)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/manifests/"+md.String()):
			w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
			w.Header().Set("Docker-Content-Digest", md.String())
			_, _ = w.Write(mb)
		case strings.HasSuffix(r.URL.Path, "/blobs/"+ld.String()):
			w.Header().Set("Docker-Content-Digest", ld.String())
			_, _ = w.Write(layer)
		case strings.HasSuffix(r.URL.Path, "/blobs/"+cd.String()):
			_, _ = w.Write(cfg)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), md.String()
}

func TestOCIBundle(t *testing.T) {
	data := goodBundle(t)
	host, md := fakeRegistry(t, data, layerType)
	f := &Fetcher{plainHTTP: true}
	dir, err := unpack(t, f, BundleSpec{OCI: host + "/team/app@" + md}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "manifest.yaml")); err != nil {
		t.Fatal(err)
	}
	for name, ref := range map[string]string{
		"tag":            host + "/team/app:latest",
		"wrong digest":   host + "/team/app@sha256:" + strings.Repeat("0", 64),
		"no digest":      host + "/team/app@",
		"sha512 digest":  host + "/team/app@sha512:" + strings.Repeat("0", 128),
		"bad repository": "not a ref@" + md,
	} {
		if _, err := unpack(t, f, BundleSpec{OCI: ref}, ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	host2, md2 := fakeRegistry(t, data, "application/vnd.oci.image.layer.v1.tar")
	if _, err := unpack(t, f, BundleSpec{OCI: host2 + "/team/app@" + md2}, ""); err == nil {
		t.Error("a layer of another type was accepted")
	}
}

// ---- the whole job through Run ----

func inlineSpec(t *testing.T, files ...tarEntry) (BundleSpec, string) {
	data := makeTarGz(t, files...)
	return BundleSpec{Inline: base64.StdEncoding.EncodeToString(data)}, sha(data)
}

func TestRunEndToEndWithSecretsAndJobDir(t *testing.T) {
	// The same job on both systems: a line to stdout, a line to stderr, exit 3.
	cmd := "echo hello {{ params.who }}; echo got-{{ params.token }} >&2; exit 3"
	if runtime.GOOS == "windows" {
		cmd = "Write-Output 'hello {{ params.who }}'; [Console]::Error.WriteLine('got-{{ params.token }}'); exit 3"
	}
	spec, sum := inlineSpec(t,
		tarEntry{name: "manifest.yaml", body: "name: e\nversion: 1\nworkflows: {main: main.yaml}\nparams:\n  who: {type: string, default: world}\n  token: {type: string}\n"},
		tarEntry{name: "main.yaml", body: "name: e\njobs:\n  - name: A\n    steps:\n      - {name: say, uses: shell, output: out, with: {command: \"" + strings.ReplaceAll(cmd, "\"", "\\\"") + "\"}}\n"},
	)
	jobDir := filepath.Join(t.TempDir(), "job")
	_ = os.Mkdir(jobDir, 0o700)
	var logbuf bytes.Buffer
	mask := &secret.Masker{}
	mask.Add("fake-fake-value")
	log := joblog.New(&logbuf, "job-12345678", 1, mask)
	resp := RunPayload(context.Background(), Payload{
		Mode: "run", Bundle: spec, SHA256: sum,
		Secrets: map[string]string{"token": "fake-fake-value"},
	}, actions.Job{ID: "job-12345678", Attempt: 1, Allowed: []string{"appdeploy", "shell"}, Dir: jobDir}, log, mask, &Fetcher{})
	if resp.ExitCode == 0 || resp.Error == "" {
		t.Fatalf("a failing step reported success: %+v", resp)
	}
	var rep Report
	if err := json.Unmarshal(resp.Output, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Steps[0].Status != "failed" || !strings.Contains(rep.Steps[0].Error, "exit status 3") {
		t.Fatalf("%+v", rep.Steps)
	}
	if !strings.Contains(rep.Steps[0].Error, "got-***") {
		t.Fatalf("stderr detail missing or not masked: %q", rep.Steps[0].Error)
	}
	for _, blob := range []string{resp.Error, string(resp.Output), logbuf.String()} {
		if strings.Contains(blob, "fake-fake-value") {
			t.Fatalf("secret leaked: %s", blob)
		}
	}
}

func TestRunSucceedsAndPlanRunsNothing(t *testing.T) {
	spec, sum := inlineSpec(t,
		tarEntry{name: "manifest.yaml", body: okManifest},
		tarEntry{name: "main.yaml", body: "name: b\njobs:\n  - {name: A, steps: [{name: s, uses: shell, output: o, with: {command: \"echo ran > marker.txt; echo done\"}}]}\n"},
	)
	allowed := []string{"appdeploy", "shell"}
	run := func(mode string, dir string) actions.Response {
		return RunPayload(context.Background(), Payload{Mode: mode, Bundle: spec, SHA256: sum},
			actions.Job{ID: "job-12345678", Attempt: 1, Allowed: allowed, Dir: dir}, nil, &secret.Masker{}, &Fetcher{})
	}
	planDir := t.TempDir()
	if resp := run("plan", planDir); resp.ExitCode != 0 || resp.Error != "" {
		t.Fatalf("%+v", resp)
	}
	if _, err := os.Stat(filepath.Join(planDir, "bundle", "marker.txt")); err == nil {
		t.Fatal("plan mode ran the step")
	}
	runDir := t.TempDir()
	resp := run("run", runDir)
	if resp.ExitCode != 0 || resp.Error != "" {
		t.Fatalf("%+v", resp)
	}
	var rep Report
	_ = json.Unmarshal(resp.Output, &rep)
	if strings.TrimSpace(rep.Outputs["o"].(string)) != "done" {
		t.Fatalf("%+v", rep.Outputs)
	}
	// An action the agent does not allow stops the whole job.
	denied := RunPayload(context.Background(), Payload{Mode: "run", Bundle: spec, SHA256: sum},
		actions.Job{ID: "job-12345678", Attempt: 1, Allowed: []string{"appdeploy"}, Dir: t.TempDir()}, nil, &secret.Masker{}, &Fetcher{})
	if denied.ExitCode == 0 || !strings.Contains(denied.Error, "not allowed") {
		t.Fatalf("%+v", denied)
	}
}

func TestRunRemovesItsOwnJobDirectory(t *testing.T) {
	before, _ := filepath.Glob(filepath.Join(os.TempDir(), "imas-appdeploy-*"))
	spec, sum := inlineSpec(t, tarEntry{name: "manifest.yaml", body: okManifest}, tarEntry{name: "main.yaml", body: okWorkflow})
	RunPayload(context.Background(), Payload{Mode: "plan", Bundle: spec, SHA256: sum},
		actions.Job{ID: "job-12345678", Attempt: 1, Allowed: []string{"appdeploy", "t-echo"}}, nil, &secret.Masker{}, &Fetcher{})
	after, _ := filepath.Glob(filepath.Join(os.TempDir(), "imas-appdeploy-*"))
	if len(after) != len(before) {
		t.Fatalf("job directory left behind: %v", after)
	}
}

// fileURL names a local repository the way go-git wants it on every system.
func fileURL(p string) string {
	u := filepath.ToSlash(p)
	if !strings.HasPrefix(u, "/") {
		u = "/" + u
	}
	return "file://" + u
}
