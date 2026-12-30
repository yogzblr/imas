package localact

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/secret"
)

func testEnv(t *testing.T) registry.Env {
	t.Helper()
	dir := t.TempDir()
	return registry.Env{ManifestDir: dir, WorkDir: t.TempDir(), Environ: os.Environ(), Mask: &secret.Masker{}}
}

// call runs a registered action the way the engine does: Check, then Run.
func call(t *testing.T, ctx context.Context, env registry.Env, name string, with map[string]any) (registry.Output, error) {
	t.Helper()
	a, err := registry.Get(name, []string{name})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Check(with); err != nil {
		return registry.Output{}, fmt.Errorf("check: %w", err)
	}
	return a.Run(ctx, env, with)
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ---- Check ----

func TestCheckRefusesUnknownAndMissingFields(t *testing.T) {
	env := testEnv(t)
	for _, c := range []struct {
		name string
		with map[string]any
	}{
		{"shell", map[string]any{"command": "x", "bogus": 1}},
		{"shell", map[string]any{}},
		{"download", map[string]any{"url": "https://x"}},
		{"file", map[string]any{"path": "x"}},
		{"git", map[string]any{"repo": "https://x", "dest": "d", "auth": map[string]any{"token": "t"}}},
		{"config-patch", map[string]any{"file": "f", "operations": []any{map[string]any{"path": "a", "bogus": 1}}}},
		{"template", map[string]any{"templates": []any{map[string]any{"src": "a", "dest": "b", "mode": 1}}}},
		{"http", map[string]any{"url": "https://x", "insecure": true}},
		{"run_sql", map[string]any{"query": "select 1", "skip_tls": true}},
	} {
		a, _ := registry.Get(c.name, []string{c.name})
		if err := a.Check(c.with); err == nil {
			t.Errorf("%s %v: accepted", c.name, c.with)
		}
	}
	_ = env
}

func TestLooseDecode(t *testing.T) {
	var a struct {
		N int    `json:"n"`
		B bool   `json:"b"`
		S string `json:"s"`
	}
	if err := decode(map[string]any{"n": "42", "b": "true", "s": int64(7)}, &a); err != nil || a.N != 42 || !a.B || a.S != "7" {
		t.Fatalf("%+v, %v", a, err)
	}
	if err := decode(map[string]any{"n": "forty"}, &a); err == nil {
		t.Fatal("text accepted for an integer")
	}
}

// ---- shell ----

func sh(unix, windows string) string {
	if runtime.GOOS == "windows" {
		return windows
	}
	return unix
}

func TestShellStdoutExitAndEnv(t *testing.T) {
	env := testEnv(t)
	out, err := call(t, context.Background(), env, "shell", map[string]any{
		"command": sh(`echo "hello $IMAS_X"`, `Write-Output "hello $env:IMAS_X"`),
		"env":     map[string]any{"IMAS_X": "world"},
	})
	if err != nil || strings.TrimSpace(out.Stdout) != "hello world" {
		t.Fatalf("%q, %v", out.Stdout, err)
	}
	out, err = call(t, context.Background(), env, "shell", map[string]any{
		"command": sh(`echo partial; echo "bad thing" >&2; exit 7`, `Write-Output 'partial'; [Console]::Error.WriteLine('bad thing'); exit 7`),
	})
	if err == nil || !strings.Contains(err.Error(), "exit status 7") || !strings.Contains(err.Error(), "bad thing") {
		t.Fatalf("%v", err)
	}
	if strings.TrimSpace(out.Stdout) != "partial" {
		t.Fatalf("output so far is lost: %q", out.Stdout)
	}
}

func TestShellDirDefaultsToBundle(t *testing.T) {
	env := testEnv(t)
	write(t, filepath.Join(env.ManifestDir, "sub", "f.txt"), "x")
	out, err := call(t, context.Background(), env, "shell", map[string]any{"command": sh("pwd", "(Get-Location).Path")})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(env.ManifestDir)
	got, _ := filepath.EvalSymlinks(strings.TrimSpace(out.Stdout))
	if got != want {
		t.Fatalf("cwd %q, want %q", got, want)
	}
	out, err = call(t, context.Background(), env, "shell", map[string]any{"command": sh("pwd", "(Get-Location).Path"), "dir": "sub"})
	if err != nil || !strings.HasSuffix(filepath.ToSlash(strings.TrimSpace(out.Stdout)), "/sub") {
		t.Fatalf("%q, %v", out.Stdout, err)
	}
}

func TestShellEnvIsMinimal(t *testing.T) {
	t.Setenv("IMAS_AGENT_SECRET", "agent-only")
	env := testEnv(t)
	env.Environ = []string{"PATH=" + os.Getenv("PATH"), "SystemRoot=" + os.Getenv("SystemRoot")}
	out, err := call(t, context.Background(), env, "shell", map[string]any{"command": sh(`echo "[$IMAS_AGENT_SECRET]"`, `Write-Output "[$env:IMAS_AGENT_SECRET]"`)})
	if err != nil || strings.TrimSpace(out.Stdout) != "[]" {
		t.Fatalf("%q, %v", out.Stdout, err)
	}
}

func TestShellTimeoutReturnsOutputSoFarAndKillsGrandchildren(t *testing.T) {
	env := testEnv(t)
	pidfile := filepath.Join(t.TempDir(), "pid")
	command := sh(
		`echo started; sleep 60 & echo $! > `+pidfile+`; wait`,
		`Write-Output 'started'; $p = Start-Process -PassThru -WindowStyle Hidden powershell.exe -ArgumentList '-NoProfile','-Command','Start-Sleep 60'; $p.Id | Out-File -Encoding ascii `+pidfile+`; Start-Sleep 60`,
	)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	start := time.Now()
	out, err := call(t, ctx, env, "shell", map[string]any{"command": command})
	if err == nil {
		t.Fatal("no error")
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Fatalf("took %v", took)
	}
	if !strings.Contains(out.Stdout, "started") {
		t.Fatalf("output so far is lost: %q", out.Stdout)
	}
	raw := strings.TrimSpace(strings.TrimPrefix(read(t, pidfile), "\ufeff"))
	pid, perr := strconv.Atoi(raw)
	if perr != nil {
		t.Fatalf("no grandchild pid in %q", raw)
	}
	deadline := time.Now().Add(10 * time.Second)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("grandchild %d is still running", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestShellEmptyCommandAndBadEnv(t *testing.T) {
	env := testEnv(t)
	if _, err := call(t, context.Background(), env, "shell", map[string]any{"command": "  "}); err == nil {
		t.Fatal("empty command accepted")
	}
	if _, err := call(t, context.Background(), env, "shell", map[string]any{"command": "x", "env": map[string]any{"A=B": "c"}}); err == nil {
		t.Fatal("bad env name accepted")
	}
}

// ---- file ----

func TestFileMkdirCopyRemove(t *testing.T) {
	env := testEnv(t)
	root := t.TempDir()
	write(t, filepath.Join(env.ManifestDir, "files", "a.txt"), "A")
	write(t, filepath.Join(env.ManifestDir, "files", "sub", "b.txt"), "B")
	ctx := context.Background()
	if _, err := call(t, ctx, env, "file", map[string]any{"action": "mkdir", "path": filepath.Join(root, "x", "y"), "mode": "0750"}); err != nil {
		t.Fatal(err)
	}
	if _, err := call(t, ctx, env, "file", map[string]any{"action": "copy", "src": "files/a.txt", "dest": filepath.Join(root, "x", "a.txt")}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(root, "x", "a.txt")); got != "A" {
		t.Fatal(got)
	}
	if _, err := call(t, ctx, env, "file", map[string]any{"action": "copy", "src": "files", "dest": filepath.Join(root, "tree")}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(root, "tree", "sub", "b.txt")); got != "B" {
		t.Fatal(got)
	}
	// An absolute source on the host is allowed.
	if _, err := call(t, ctx, env, "file", map[string]any{"action": "copy", "src": filepath.Join(root, "x", "a.txt"), "dest": filepath.Join(root, "copy.txt")}); err != nil {
		t.Fatal(err)
	}
	if _, err := call(t, ctx, env, "file", map[string]any{"action": "remove", "paths": []any{filepath.Join(root, "tree"), filepath.Join(root, "copy.txt")}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"tree", "copy.txt"} {
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			t.Fatalf("%s still there", p)
		}
	}
	// Removing what is not there is fine.
	if _, err := call(t, ctx, env, "file", map[string]any{"action": "remove", "path": filepath.Join(root, "nothing")}); err != nil {
		t.Fatal(err)
	}
}

func TestFileRelativeSourceCannotLeaveTheBundle(t *testing.T) {
	env := testEnv(t)
	outside := filepath.Join(filepath.Dir(env.ManifestDir), "outside-"+filepath.Base(env.ManifestDir))
	write(t, outside, "secret")
	defer os.Remove(outside)
	for _, src := range []string{"../" + filepath.Base(outside), "a/../../" + filepath.Base(outside)} {
		if _, err := call(t, context.Background(), env, "file", map[string]any{"action": "copy", "src": src, "dest": filepath.Join(t.TempDir(), "d")}); err == nil {
			t.Errorf("copied %q out of the bundle", src)
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(outside, filepath.Join(env.ManifestDir, "link")); err != nil {
			t.Fatal(err)
		}
		if _, err := call(t, context.Background(), env, "file", map[string]any{"action": "copy", "src": "link", "dest": filepath.Join(t.TempDir(), "d")}); err == nil {
			t.Error("copied through a symlink out of the bundle")
		}
	}
}

func TestFileRemoveRefusesRootsAndBundle(t *testing.T) {
	env := testEnv(t)
	root := filepath.VolumeName(env.ManifestDir) + string(filepath.Separator)
	for _, p := range []string{root, env.ManifestDir, ""} {
		if _, err := call(t, context.Background(), env, "file", map[string]any{"action": "remove", "path": p}); err == nil {
			t.Errorf("removed %q", p)
		}
	}
}

func TestFileChmod(t *testing.T) {
	env := testEnv(t)
	p := filepath.Join(t.TempDir(), "f")
	write(t, p, "x")
	_, err := call(t, context.Background(), env, "file", map[string]any{"action": "chmod", "path": p, "mode": "0600"})
	if runtime.GOOS == "windows" {
		if err == nil {
			t.Fatal("chmod worked on Windows")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	// YAML's 0755 arrives as the number 493.
	if _, err := call(t, context.Background(), env, "file", map[string]any{"action": "chmod", "path": p, "mode": 493}); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", st.Mode())
	}
	for _, bad := range []any{755, "999", "04755", "rwx", 1.5} {
		if _, err := call(t, context.Background(), env, "file", map[string]any{"action": "chmod", "path": p, "mode": bad}); err == nil {
			t.Errorf("mode %v accepted", bad)
		}
	}
}

func TestFileArchiveRoundTrip(t *testing.T) {
	for _, format := range []string{"tar.gz", "zip"} {
		t.Run(format, func(t *testing.T) {
			env := testEnv(t)
			src := filepath.Join(t.TempDir(), "tree")
			write(t, filepath.Join(src, "a.txt"), "A")
			write(t, filepath.Join(src, "d", "b.txt"), "B")
			arc := filepath.Join(t.TempDir(), "out."+format)
			ctx := context.Background()
			if _, err := call(t, ctx, env, "file", map[string]any{"action": "archive", "src": src, "dest": arc, "format": format}); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(t.TempDir(), "x")
			if _, err := call(t, ctx, env, "file", map[string]any{"action": "unarchive", "src": arc, "dest": dest}); err != nil {
				t.Fatal(err)
			}
			if read(t, filepath.Join(dest, "a.txt")) != "A" || read(t, filepath.Join(dest, "d", "b.txt")) != "B" {
				t.Fatal("contents differ")
			}
		})
	}
}

func TestFileUnarchiveRefusesHostileArchives(t *testing.T) {
	env := testEnv(t)
	mk := func(entries ...*tar.Header) string {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		for _, h := range entries {
			if h.Typeflag == 0 {
				h.Typeflag = tar.TypeReg
			}
			h.Mode = 0o644
			if err := tw.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
		}
		_ = tw.Close()
		_ = zw.Close()
		p := filepath.Join(t.TempDir(), "h.tar.gz")
		if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, arc := range map[string]string{
		"slip":        mk(&tar.Header{Name: "../evil"}),
		"abs":         mk(&tar.Header{Name: "/tmp/evil-imas"}),
		"symlink out": mk(&tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "../../etc"}),
		"hardlink":    mk(&tar.Header{Name: "h", Typeflag: tar.TypeLink, Linkname: "/etc/passwd"}),
	} {
		parent := t.TempDir()
		dest := filepath.Join(parent, "d")
		if _, err := call(t, context.Background(), env, "file", map[string]any{"action": "unarchive", "src": arc, "dest": dest}); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(filepath.Join(parent, "evil")); err == nil {
			t.Errorf("%s: wrote outside", name)
		}
	}
}

func TestFileUnknownAction(t *testing.T) {
	if _, err := call(t, context.Background(), testEnv(t), "file", map[string]any{"action": "explode"}); err == nil {
		t.Fatal("accepted")
	}
}

// ---- download ----

func tlsServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func TestDownload(t *testing.T) {
	body := []byte("binary-content")
	sum := sha256.Sum256(body)
	hexsum := hex.EncodeToString(sum[:])
	var gotHeader string
	srv := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Token")
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	})
	transport = srv.Client().Transport
	t.Cleanup(func() { transport = nil })
	env := testEnv(t)
	dest := filepath.Join(t.TempDir(), "sub", "tool")
	ctx := context.Background()
	out, err := call(t, ctx, env, "download", map[string]any{"url": srv.URL + "/f", "dest": dest, "checksum": "sha256:" + hexsum, "executable": true, "headers": map[string]any{"X-Token": "tok"}})
	if err != nil {
		t.Fatal(err)
	}
	if read(t, dest) != string(body) || gotHeader != "tok" {
		t.Fatalf("content or header wrong (%q)", gotHeader)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(dest); st.Mode().Perm() != 0o755 {
			t.Fatalf("mode %v", st.Mode())
		}
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(out.Stdout), &res); err != nil || res["sha256"] != hexsum {
		t.Fatalf("%s", out.Stdout)
	}

	bad := filepath.Join(t.TempDir(), "bad")
	if _, err := call(t, ctx, env, "download", map[string]any{"url": srv.URL + "/f", "dest": bad, "checksum": "sha256:" + strings.Repeat("0", 64)}); err == nil {
		t.Fatal("wrong checksum accepted")
	}
	if _, err := os.Stat(bad); err == nil {
		t.Fatal("a file that failed its checksum was left in place")
	}
	if entries, _ := os.ReadDir(filepath.Dir(bad)); len(entries) != 0 {
		t.Fatalf("temporary file left: %v", entries)
	}
	for name, with := range map[string]map[string]any{
		"http":        {"url": "http://example.com/f", "dest": bad},
		"credentials": {"url": "https://user:pw@example.com/f", "dest": bad},
		"404":         {"url": srv.URL + "/missing", "dest": bad},
		"checksum":    {"url": srv.URL + "/f", "dest": bad, "checksum": "md5:abc"},
		"not hex":     {"url": srv.URL + "/f", "dest": bad, "checksum": "sha256:" + strings.Repeat("z", 64)},
	} {
		if _, err := call(t, ctx, env, "download", with); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDownloadSendsNothingToAnotherHost(t *testing.T) {
	var leaked string
	other := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("X-Token") + r.Header.Get("Authorization")
		_, _ = w.Write([]byte("ok"))
	})
	first := tlsServer(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/x", http.StatusFound) })
	pool := first.Client().Transport.(*http.Transport).Clone()
	pool.TLSClientConfig.RootCAs.AddCert(other.Certificate())
	transport = pool
	t.Cleanup(func() { transport = nil })
	_, err := call(t, context.Background(), testEnv(t), "download", map[string]any{
		"url": first.URL + "/f", "dest": filepath.Join(t.TempDir(), "f"),
		"headers": map[string]any{"X-Token": "tok", "Authorization": "Bearer abc"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if leaked != "" {
		t.Fatalf("headers reached the other host: %q", leaked)
	}
}

func TestDownloadStopsWithContext(t *testing.T) {
	srv := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	})
	transport = srv.Client().Transport
	t.Cleanup(func() { transport = nil })
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	dest := filepath.Join(t.TempDir(), "f")
	start := time.Now()
	_, err := call(t, ctx, testEnv(t), "download", map[string]any{"url": srv.URL, "dest": dest})
	if err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	if _, err := os.Stat(dest); err == nil {
		t.Fatal("partial file left")
	}
}

// ---- git ----

func TestGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("the git binary is needed for go-git's local transport in this test: ", err)
	}
	repoDir := t.TempDir()
	repo, err := git.PlainInit(repoDir, false)
	if err != nil {
		t.Fatal(err)
	}
	wt, _ := repo.Worktree()
	sig := &object.Signature{Name: "t", Email: "t@example.invalid", When: time.Unix(1_700_000_000, 0)}
	commit := func(file, body string) plumbing.Hash {
		write(t, filepath.Join(repoDir, file), body)
		if _, err := wt.Add("."); err != nil {
			t.Fatal(err)
		}
		h, err := wt.Commit("c", &git.CommitOptions{Author: sig})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	first := commit("f.txt", "one")
	if _, err := repo.CreateTag("v1", first, nil); err != nil {
		t.Fatal(err)
	}
	commit("f.txt", "two")
	env := testEnv(t)
	run := func(a gitArgs) (registry.Output, error) {
		a.allowAnyURL = true // a local path stands in for the https URL
		return runGit(context.Background(), env, a)
	}
	dest := filepath.Join(t.TempDir(), "d")
	out, err := run(gitArgs{Repo: fileURL(repoDir), Dest: dest})
	if err != nil || read(t, filepath.Join(dest, "f.txt")) != "two" {
		t.Fatalf("%v", err)
	}
	var res map[string]string
	_ = json.Unmarshal([]byte(out.Stdout), &res)
	if len(res["commit"]) != 40 {
		t.Fatalf("%s", out.Stdout)
	}
	dest = filepath.Join(t.TempDir(), "d")
	if _, err := run(gitArgs{Repo: fileURL(repoDir), Dest: dest, Ref: "v1", Depth: 1}); err != nil || read(t, filepath.Join(dest, "f.txt")) != "one" {
		t.Fatalf("tag: %v", err)
	}
	dest = filepath.Join(t.TempDir(), "d")
	if _, err := run(gitArgs{Repo: fileURL(repoDir), Dest: dest, Ref: first.String()}); err != nil || read(t, filepath.Join(dest, "f.txt")) != "one" {
		t.Fatalf("commit: %v", err)
	}
	if _, err := run(gitArgs{Repo: fileURL(repoDir), Dest: dest}); err == nil {
		t.Fatal("a non-empty dest was accepted")
	}
	if _, err := run(gitArgs{Repo: fileURL(repoDir), Dest: filepath.Join(t.TempDir(), "n"), Ref: "nonesuch"}); err == nil {
		t.Fatal("unknown ref accepted")
	}
	// The real action takes https only.
	if _, err := runGit(context.Background(), env, gitArgs{Repo: fileURL(repoDir), Dest: filepath.Join(t.TempDir(), "n")}); err == nil {
		t.Fatal("a path was accepted as the repository")
	}
	if _, err := runGit(context.Background(), env, gitArgs{Repo: "git@github.com:x/y.git", Dest: filepath.Join(t.TempDir(), "n")}); err == nil {
		t.Fatal("ssh URL accepted")
	}
	for _, repo := range []string{"ssh://git@github.com/x/y.git", "http://example.com/x.git", "git://example.com/x.git"} {
		_, err := runGit(context.Background(), env, gitArgs{Repo: repo, Dest: filepath.Join(t.TempDir(), "n")})
		if err == nil || !strings.Contains(err.Error(), "https") {
			t.Fatalf("%s: %v", repo, err)
		}
	}
}

func TestGitMasksPassword(t *testing.T) {
	env := testEnv(t)
	_, _ = runGit(context.Background(), env, gitArgs{Repo: "git://x", Dest: filepath.Join(t.TempDir(), "n"), Auth: &gitAuth{Username: "u", Password: "fake-pw-value"}})
	_, _ = runGit(context.Background(), env, gitArgs{Repo: "https://127.0.0.1:1/x.git", Dest: filepath.Join(t.TempDir(), "n"), Auth: &gitAuth{Username: "u", Password: "fake-pw-value"}})
	if got := env.Mask.String("x fake-pw-value y"); strings.Contains(got, "fake-pw-value") {
		t.Fatal("the password was not registered for masking")
	}
}

// ---- template ----

func TestTemplate(t *testing.T) {
	env := testEnv(t)
	write(t, filepath.Join(env.ManifestDir, "t", "a.conf.j2"), "port={{ vars.port }}")
	ctx := WithRendering(context.Background(), Rendering{Render: func(text string, vars map[string]any) (string, error) {
		if text != "port={{ vars.port }}" {
			return "", errors.New("wrong text")
		}
		return strings.ReplaceAll(text, "{{ vars.port }}", fmt.Sprint(vars["port"])), nil
	}})
	dest := filepath.Join(t.TempDir(), "out", "a.conf")
	if _, err := call(t, ctx, env, "template", map[string]any{"src": "t/a.conf.j2", "dest": dest, "vars": map[string]any{"port": 8080}}); err != nil {
		t.Fatal(err)
	}
	if read(t, dest) != "port=8080" {
		t.Fatal(read(t, dest))
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(dest); st.Mode().Perm() != 0o600 {
			t.Fatalf("a new file has mode %v", st.Mode().Perm())
		}
		_ = os.Chmod(dest, 0o640)
		if _, err := call(t, ctx, env, "template", map[string]any{"src": "t/a.conf.j2", "dest": dest, "vars": map[string]any{"port": 1}}); err != nil {
			t.Fatal(err)
		}
		if st, _ := os.Stat(dest); st.Mode().Perm() != 0o640 {
			t.Fatalf("an existing file's mode changed to %v", st.Mode().Perm())
		}
	}
	d2 := filepath.Join(t.TempDir(), "two")
	if _, err := call(t, ctx, env, "template", map[string]any{"templates": []any{map[string]any{"src": "t/a.conf.j2", "dest": d2}}, "vars": map[string]any{"port": 2}}); err != nil || read(t, d2) != "port=2" {
		t.Fatalf("%v", err)
	}
	for name, with := range map[string]map[string]any{
		"both":      {"src": "t/a.conf.j2", "dest": d2, "templates": []any{map[string]any{"src": "a", "dest": "b"}}},
		"none":      {},
		"escape":    {"src": "../../etc/passwd", "dest": d2},
		"no dest":   {"src": "t/a.conf.j2"},
		"missing":   {"src": "t/none", "dest": d2},
		"half pair": {"templates": []any{map[string]any{"src": "t/a.conf.j2"}}},
	} {
		if _, err := call(t, ctx, env, "template", with); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := call(t, context.Background(), env, "template", map[string]any{"src": "t/a.conf.j2", "dest": d2}); err == nil {
		t.Error("ran without a rendering context")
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
