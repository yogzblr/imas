package remote

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/secret"
)

func testEnv(t *testing.T) registry.Env {
	t.Helper()
	return registry.Env{ManifestDir: t.TempDir(), WorkDir: t.TempDir(), Mask: &secret.Masker{}}
}

func runSSH(t *testing.T, env registry.Env, with map[string]any) (registry.Output, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := (sshAction{}).Check(with); err != nil {
		t.Fatalf("Check: %v", err)
	}
	return sshAction{}.Run(ctx, env, with)
}

func echoExec(cmd string, stdin io.Reader, stdout, stderr io.Writer, _ <-chan struct{}) int {
	fmt.Fprint(stdout, "ran:"+cmd)
	return 0
}

func TestSSHRunPasswordAndKnownHosts(t *testing.T) {
	f := startFakeSSH(t, &fakeSSH{Password: "pw-1234", Exec: echoExec})
	env := testEnv(t)
	out, err := runSSH(t, env, map[string]any{
		"hosts": []any{f.Addr}, "command": "uname -a", "user": "deploy", "password": "pw-1234",
		"known_hosts": knownHostsFor(t, f.Addr, f.HostKey.PublicKey()),
	})
	if err != nil || out.Stdout != "ran:uname -a" {
		t.Fatalf("out=%q err=%v", out.Stdout, err)
	}
}

func TestSSHHostKeyChecks(t *testing.T) {
	f := startFakeSSH(t, &fakeSSH{Password: "pw", Exec: echoExec})
	other, _ := newKey(t)
	empty := filepath.Join(t.TempDir(), "kh")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, kh := range map[string]string{
		"unknown host": empty,
		"wrong key":    knownHostsFor(t, f.Addr, other.PublicKey()),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := runSSH(t, testEnv(t), map[string]any{
				"hosts": f.Addr, "command": "id", "password": "pw", "known_hosts": kh,
			})
			if err == nil || !strings.Contains(err.Error(), "known_hosts") {
				t.Fatalf("want a known_hosts error, got %v", err)
			}
			if len(f.Commands()) != 0 {
				t.Fatal("a command ran on an unverified host")
			}
		})
	}
	// Strict checking is the default: with no known_hosts anywhere it fails.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	if _, err := runSSH(t, testEnv(t), map[string]any{"hosts": f.Addr, "command": "id", "password": "pw"}); err == nil {
		t.Fatal("ran without a known_hosts file")
	}
	// The opt-out is explicit.
	if _, err := runSSH(t, testEnv(t), map[string]any{
		"hosts": f.Addr, "command": "id", "password": "pw", "strict_host_key": false,
	}); err != nil {
		t.Fatalf("strict_host_key=false: %v", err)
	}
}

func TestSSHKeyAuthInMemoryIsMasked(t *testing.T) {
	signer, pemKey := newKey(t)
	f := startFakeSSH(t, &fakeSSH{Auth: signer.PublicKey(), Exec: func(string, io.Reader, io.Writer, io.Writer, <-chan struct{}) int { return 3 }})
	env := testEnv(t)
	_, err := runSSH(t, env, map[string]any{
		"hosts": f.Addr, "command": "false", "key": string(pemKey), "strict_host_key": false,
	})
	if err == nil || !strings.Contains(err.Error(), "status 3") {
		t.Fatalf("want exit status 3, got %v", err)
	}
	if env.Mask.String(string(pemKey)) == string(pemKey) {
		t.Fatal("the key was not registered as secret")
	}
	// A key from a file works too, relative to the bundle.
	if err := os.WriteFile(filepath.Join(env.ManifestDir, "id"), pemKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = runSSH(t, env, map[string]any{
		"hosts": f.Addr, "command": "false", "key": "id", "strict_host_key": false,
	}); err == nil || !strings.Contains(err.Error(), "status 3") {
		t.Fatalf("key file: %v", err)
	}
}

func TestSSHWrongPassword(t *testing.T) {
	f := startFakeSSH(t, &fakeSSH{Password: "right", Exec: echoExec})
	env := testEnv(t)
	_, err := runSSH(t, env, map[string]any{
		"hosts": f.Addr, "command": "id", "password": "wrong-secret-pw", "strict_host_key": false,
	})
	if err == nil || strings.Contains(err.Error(), "wrong-secret-pw") || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("err=%v", err)
	}
}

func TestSSHErrorMasksRemoteOutput(t *testing.T) {
	f := startFakeSSH(t, &fakeSSH{Password: "pw", Exec: func(_ string, _ io.Reader, _, stderr io.Writer, _ <-chan struct{}) int {
		fmt.Fprint(stderr, "db password is Sup3rS3cret!")
		return 1
	}})
	env := testEnv(t)
	env.Mask.Add("Sup3rS3cret!")
	_, err := runSSH(t, env, map[string]any{"hosts": f.Addr, "command": "x", "password": "pw", "strict_host_key": false})
	if err == nil || strings.Contains(err.Error(), "Sup3rS3cret") || !strings.Contains(err.Error(), "***") {
		t.Fatalf("err=%v", err)
	}
}

func TestSSHBecomeSudoPasswordOnStdin(t *testing.T) {
	var gotStdin atomic.Value
	f := startFakeSSH(t, &fakeSSH{Password: "login", Exec: func(cmd string, stdin io.Reader, stdout, _ io.Writer, _ <-chan struct{}) int {
		b, _ := io.ReadAll(io.LimitReader(stdin, 64))
		gotStdin.Store(string(b))
		return 0
	}})
	env := testEnv(t)
	_, err := runSSH(t, env, map[string]any{
		"hosts": f.Addr, "command": "id; echo 'x'", "user": "deploy", "password": "login", "strict_host_key": false,
		"become": map[string]any{"enabled": true, "password": "sudo-pw-9"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cmds := f.Commands()
	if len(cmds) != 1 || strings.Contains(cmds[0], "sudo-pw-9") {
		t.Fatalf("command line leaks the password: %v", cmds)
	}
	want := `sudo -S -p '' -u 'root' -- sh -c 'id; echo '\''x'\'''`
	if cmds[0] != want {
		t.Fatalf("command line\n got %s\nwant %s", cmds[0], want)
	}
	if s, _ := gotStdin.Load().(string); s != "sudo-pw-9\n" {
		t.Fatalf("stdin = %q", s)
	}
}

func TestSSHBecomeUnknownMethodRunsNothing(t *testing.T) {
	f := startFakeSSH(t, &fakeSSH{Password: "pw", Exec: echoExec})
	with := map[string]any{
		"hosts": f.Addr, "command": "id", "password": "pw", "strict_host_key": false,
		"become": map[string]any{"enabled": true, "method": "sudoo"},
	}
	if err := (sshAction{}).Check(with); err == nil {
		t.Fatal("Check accepted an unknown method")
	}
	if _, err := (sshAction{}).Run(context.Background(), testEnv(t), with); err == nil {
		t.Fatal("Run accepted an unknown method")
	}
	if len(f.Commands()) != 0 {
		t.Fatalf("ran without escalation: %v", f.Commands())
	}
}

func TestSSHMultipleHosts(t *testing.T) {
	a := startFakeSSH(t, &fakeSSH{Password: "pw", Exec: func(_ string, _ io.Reader, o, _ io.Writer, _ <-chan struct{}) int { fmt.Fprint(o, "A"); return 0 }})
	b := startFakeSSH(t, &fakeSSH{Password: "pw", Exec: func(_ string, _ io.Reader, _, e io.Writer, _ <-chan struct{}) int { fmt.Fprint(e, "broken"); return 2 }})
	hosts := a.Addr + ", " + b.Addr
	out, err := runSSH(t, testEnv(t), map[string]any{"hosts": hosts, "command": "x", "password": "pw", "strict_host_key": false})
	if err == nil || !strings.Contains(err.Error(), b.Addr) || strings.Contains(err.Error(), a.Addr+": ") {
		t.Fatalf("err=%v", err)
	}
	var m map[string]string
	if json.Unmarshal([]byte(out.Stdout), &m) != nil || m[a.Addr] != "A" {
		t.Fatalf("out=%q", out.Stdout)
	}
	// In sequence, the first failure stops the rest.
	out, err = runSSH(t, testEnv(t), map[string]any{"hosts": []any{b.Addr, a.Addr}, "command": "x", "password": "pw", "strict_host_key": false, "parallel": false})
	if err == nil || strings.Contains(out.Stdout, "A") {
		t.Fatalf("sequential: out=%q err=%v", out.Stdout, err)
	}
}

func TestSSHCancelStopsTheSession(t *testing.T) {
	started := make(chan struct{})
	ended := make(chan struct{})
	f := startFakeSSH(t, &fakeSSH{Password: "pw", Exec: func(_ string, _ io.Reader, _, _ io.Writer, closed <-chan struct{}) int {
		close(started)
		<-closed
		close(ended)
		return 0
	}})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-started; cancel() }()
	t0 := time.Now()
	_, err := sshAction{}.Run(ctx, testEnv(t), map[string]any{"hosts": f.Addr, "command": "sleep 99", "password": "pw", "strict_host_key": false})
	if err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("err=%v", err)
	}
	if time.Since(t0) > 5*time.Second {
		t.Fatal("cancel was slow")
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not closed on cancel")
	}
}

func TestSSHUpload(t *testing.T) {
	f := startFakeSSH(t, &fakeSSH{Password: "pw", Exec: echoExec})
	env := testEnv(t)
	tree := filepath.Join(env.ManifestDir, "app")
	if err := os.MkdirAll(filepath.Join(tree, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(tree, "a.txt"), []byte("A"), 0o644))
	must(os.WriteFile(filepath.Join(tree, "sub", "b.txt"), []byte("B"), 0o644))
	dest := filepath.ToSlash(filepath.Join(t.TempDir(), "out"))
	_, err := runSSH(t, env, map[string]any{
		"hosts": f.Addr, "password": "pw", "strict_host_key": false,
		"upload": map[string]any{"src": "app", "dest": dest},
	})
	must(err)
	for p, want := range map[string]string{"a.txt": "A", "sub/b.txt": "B"} {
		got, err := os.ReadFile(filepath.Join(filepath.FromSlash(dest), filepath.FromSlash(p)))
		if err != nil || string(got) != want {
			t.Fatalf("%s: %q %v", p, got, err)
		}
	}
	// A single file, with its mode.
	_, err = runSSH(t, env, map[string]any{
		"hosts": f.Addr, "password": "pw", "strict_host_key": false,
		"upload": map[string]any{"src": "app/a.txt", "dest": dest + "/one.txt", "mode": "0600"},
	})
	must(err)
	if b, _ := os.ReadFile(filepath.Join(filepath.FromSlash(dest), "one.txt")); string(b) != "A" {
		t.Fatalf("single file: %q", b)
	}
	if len(f.Commands()) != 0 {
		t.Fatalf("an upload with no command ran one: %v", f.Commands())
	}
}

func TestSSHUploadRefusals(t *testing.T) {
	f := startFakeSSH(t, &fakeSSH{Password: "pw", Exec: echoExec})
	env := testEnv(t)
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.ToSlash(filepath.Join(t.TempDir(), "o"))
	with := func(src string) map[string]any {
		return map[string]any{"hosts": f.Addr, "password": "pw", "strict_host_key": false,
			"upload": map[string]any{"src": src, "dest": dest}}
	}
	if _, err := runSSH(t, env, with(outside)); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("outside file: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(env.ManifestDir, "link")); err != nil {
		t.Logf("symlinks are not available here: %v", err)
		return
	}
	if _, err := runSSH(t, env, with("link")); err == nil {
		t.Fatal("a symlink out of the bundle was uploaded")
	}
	tree := filepath.Join(env.ManifestDir, "tree")
	if err := os.Mkdir(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(tree, "l")); err != nil {
		t.Fatal(err)
	}
	if _, err := runSSH(t, env, with("tree")); err == nil || !strings.Contains(err.Error(), "link") {
		t.Fatalf("a link inside a tree: %v", err)
	}
}

func TestSSHPushKey(t *testing.T) {
	signer, pemKey := newKey(t)
	f := startFakeSSH(t, &fakeSSH{Password: "pw", Exec: echoExec})
	_, err := runSSH(t, testEnv(t), map[string]any{
		"hosts": f.Addr, "command": "id", "password": "pw", "key": string(pemKey), "push_key": true, "strict_host_key": false,
	})
	// Password auth works although the server has no use for the key.
	if err != nil {
		t.Fatal(err)
	}
	cmds := f.Commands()
	if len(cmds) != 2 || !strings.Contains(cmds[0], strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))) ||
		!strings.Contains(cmds[0], "authorized_keys") || strings.Contains(cmds[0], "PRIVATE") {
		t.Fatalf("cmds=%v", cmds)
	}
}

func TestSSHCheck(t *testing.T) {
	for name, with := range map[string]map[string]any{
		"unknown field":        {"hosts": "a", "command": "x", "pass": "y"},
		"unknown become field": {"hosts": "a", "command": "x", "become": map[string]any{"sudo": true}},
		"no hosts":             {"command": "x"},
		"nothing to do":        {"hosts": "a"},
	} {
		if err := (sshAction{}).Check(with); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Unrendered templates are not judged.
	if err := (sshAction{}).Check(map[string]any{"hosts": "{{ params.h }}", "command": "x",
		"become": map[string]any{"method": "{{ params.m }}"}}); err != nil {
		t.Errorf("template: %v", err)
	}
}

func TestHostListAndDuration(t *testing.T) {
	var a sshArgs
	if err := json.Unmarshal([]byte(`{"hosts":"a, b ,,c:2222","timeout":"5s"}`), &a); err != nil {
		t.Fatal(err)
	}
	if strings.Join(a.Hosts, "|") != "a|b|c:2222" || a.Timeout != duration(5*time.Second) {
		t.Fatalf("%v %v", a.Hosts, a.Timeout)
	}
	if err := json.Unmarshal([]byte(`{"hosts":["x","y,z"],"timeout":2}`), &a); err != nil || len(a.Hosts) != 3 || a.Timeout != duration(2*time.Second) {
		t.Fatalf("%v %v %v", err, a.Hosts, a.Timeout)
	}
}

func marshalAuthorized(s ssh.Signer) []byte { return ssh.MarshalAuthorizedKey(s.PublicKey()) }
