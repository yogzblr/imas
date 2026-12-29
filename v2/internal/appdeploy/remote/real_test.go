package remote

// Tests against real services. CI starts them and sets the variables below;
// without them a test is skipped, unless IMAS_REQUIRE_REAL_SSH=1 or IMAS_REQUIRE_REAL_WINRM=1, which CI sets.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func realEnv(t *testing.T, require string, names ...string) map[string]string {
	t.Helper()
	m := map[string]string{}
	for _, n := range names {
		m[n] = os.Getenv(n)
		if m[n] == "" {
			if os.Getenv(require) == "1" {
				t.Fatalf("%s is not set, and this run needs the real service", n)
			}
			t.Skipf("%s is not set", n)
		}
	}
	return m
}

func TestRealSSH(t *testing.T) {
	e := realEnv(t, "IMAS_REQUIRE_REAL_SSH", "IMAS_TEST_SSH_ADDR", "IMAS_TEST_SSH_USER", "IMAS_TEST_SSH_KEY", "IMAS_TEST_SSH_KNOWN_HOSTS")
	base := func() map[string]any {
		return map[string]any{"hosts": e["IMAS_TEST_SSH_ADDR"], "user": e["IMAS_TEST_SSH_USER"], "key": e["IMAS_TEST_SSH_KEY"], "known_hosts": e["IMAS_TEST_SSH_KNOWN_HOSTS"]}
	}
	with := func(kv ...any) map[string]any {
		m := base()
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	env := testEnv(t)
	run := func(w map[string]any) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		o, err := sshAction{}.Run(ctx, env, w)
		return strings.TrimSpace(o.Stdout), err
	}

	if out, err := run(with("command", "id -un")); err != nil || out != e["IMAS_TEST_SSH_USER"] {
		t.Fatalf("plain: %q %v", out, err)
	}
	if _, err := run(with("command", "exit 5")); err == nil || !strings.Contains(err.Error(), "status 5") {
		t.Fatalf("exit code: %v", err)
	}
	// A host key that is not the server's is refused with a real sshd too.
	bad := filepath.Join(t.TempDir(), "kh")
	kh, _ := os.ReadFile(e["IMAS_TEST_SSH_KNOWN_HOSTS"])
	fake := strings.Fields(string(kh))
	if len(fake) < 3 {
		t.Fatal("known_hosts has no entry")
	}
	other, _ := newKey(t)
	if err := os.WriteFile(bad, []byte(fake[0]+" "+strings.TrimSpace(string(marshalAuthorized(other)))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := run(with("command", "id", "known_hosts", bad)); err == nil || !strings.Contains(err.Error(), "known_hosts") {
		t.Fatalf("wrong host key: %v", err)
	}
	// sudo, with and without a password.
	if os.Getenv("IMAS_TEST_SSH_SUDO") == "1" {
		if out, err := run(with("command", "id -un", "become", map[string]any{"enabled": true})); err != nil || out != "root" {
			t.Fatalf("sudo: %q %v", out, err)
		}
		if out, err := run(with("command", "id -un; echo \"it's $HOME\"", "become", map[string]any{"enabled": true, "user": "root"})); err != nil || !strings.HasPrefix(out, "root\nit's /root") {
			t.Fatalf("sudo quoting: %q %v", out, err)
		}
		if _, err := run(with("command", "id", "become", map[string]any{"enabled": true, "user": "nobody-such-user"})); err == nil {
			t.Fatal("sudo to a missing user succeeded")
		}
	}
	// sudo that asks for a password: it goes in on stdin.
	if u, pw := os.Getenv("IMAS_TEST_SSH_PWUSER"), os.Getenv("IMAS_TEST_SSH_PWUSER_PASSWORD"); u != "" {
		env.Mask.Add(pw)
		out, err := run(with("user", u, "command", "id -un", "become", map[string]any{"enabled": true, "password": pw}))
		if err != nil || out != "root" {
			t.Fatalf("sudo with a password: %q %v", out, err)
		}
		if _, err := run(with("user", u, "command", "id -un", "become", map[string]any{"enabled": true, "password": "wrong-pw-1"})); err == nil {
			t.Fatal("sudo with a wrong password succeeded")
		}
		if _, err := run(with("user", u, "command", "id -un", "become", map[string]any{"enabled": true})); err == nil {
			t.Fatal("sudo -n without a password succeeded")
		}
	}
	// Upload, then read it back over ssh.
	dir := filepath.Join(env.ManifestDir, "up")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f.sh"), []byte("echo uploaded\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	remote := "/tmp/imas-d-" + filepath.Base(t.TempDir())
	if _, err := run(with("upload", map[string]any{"src": "up", "dest": remote, "mode": "0755"}, "command", "sh "+remote+"/f.sh && stat -c %a "+remote+"/f.sh && rm -r "+remote)); err != nil {
		t.Fatal(err)
	}
	if out, _ := run(with("command", "sh "+remote+"/f.sh")); out != "" {
		t.Fatal("the upload was not removed")
	}
	// A cancel stops the remote command.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	t0 := time.Now()
	if _, err := (sshAction{}).Run(ctx, env, with("command", "sleep 60")); err == nil || time.Since(t0) > 20*time.Second {
		t.Fatalf("cancel: %v after %s", err, time.Since(t0))
	}
}

func TestRealWinRM(t *testing.T) {
	e := realEnv(t, "IMAS_REQUIRE_REAL_WINRM", "IMAS_TEST_WINRM_HOST", "IMAS_TEST_WINRM_USER", "IMAS_TEST_WINRM_PASSWORD", "IMAS_TEST_WINRM_CA")
	env := testEnv(t)
	with := func(kv ...any) map[string]any {
		m := map[string]any{"hosts": e["IMAS_TEST_WINRM_HOST"], "user": e["IMAS_TEST_WINRM_USER"], "password": e["IMAS_TEST_WINRM_PASSWORD"], "ca_file": e["IMAS_TEST_WINRM_CA"]}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	run := func(w map[string]any) (string, error) {
		if err := (winrmAction{}).Check(w); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		o, err := winrmAction{}.Run(ctx, env, w)
		return strings.TrimSpace(o.Stdout), err
	}
	user := e["IMAS_TEST_WINRM_USER"]
	for _, auth := range []string{"ntlm", "basic"} {
		out, err := run(with("auth", auth, "command", "whoami"))
		if err != nil || !strings.HasSuffix(strings.ToLower(out), strings.ToLower(user)) {
			t.Fatalf("%s whoami: %q %v", auth, out, err)
		}
	}
	if _, err := run(with("command", "exit 9")); err == nil || !strings.Contains(err.Error(), "status 9") {
		t.Fatalf("exit code: %v", err)
	}
	if _, err := run(with("command", "Write-Error 'oops-text'")); err == nil || !strings.Contains(err.Error(), "oops-text") {
		t.Fatalf("stderr in error: %v", err)
	}
	if out, err := run(with("command", "echo %USERNAME%", "use_cmd", true)); err != nil || !strings.EqualFold(out, user) {
		t.Fatalf("use_cmd: %q %v", out, err)
	}
	// The password is not accepted when wrong, and not echoed.
	if _, err := run(with("password", "not-the-password-77", "command", "whoami")); err == nil || strings.Contains(err.Error(), "not-the-password-77") {
		t.Fatalf("wrong password: %v", err)
	}
	// A script too long for the command line goes through a file.
	long := "$s = 0\n" + strings.Repeat("$s += 1 # padding padding padding padding padding\n", 120) + "Write-Output $s"
	if out, err := run(with("command", long)); err != nil || out != "120" {
		t.Fatalf("long script: %q %v", out, err)
	}
	// Upload in chunks, then read the file back.
	src := filepath.Join(env.ManifestDir, "blob.bin")
	blob := []byte(strings.Repeat("0123456789abcdef", 2500)) // 40,000 bytes
	if err := os.WriteFile(src, blob, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := run(with("upload", map[string]any{"src": "blob.bin", "dest": `C:\Windows\Temp\imas-d-upload.bin`, "chunk_kb": 4},
		"command", `(Get-Item C:\Windows\Temp\imas-d-upload.bin).Length; Remove-Item C:\Windows\Temp\imas-d-upload.bin`)); err != nil || out != "40000" {
		t.Fatalf("upload: %q %v", out, err)
	}
	// become: a Scheduled Task, with output, a real exit code and cleanup.
	out, err := run(with("command", "whoami; [Console]::Error.WriteLine('to-stderr'); exit 3", "become", map[string]any{"enabled": true}))
	if err == nil || !strings.Contains(err.Error(), "status 3") || !strings.Contains(err.Error(), "to-stderr") {
		t.Fatalf("become exit code: %v", err)
	}
	if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(out)), strings.ToLower(user)) {
		t.Fatalf("become whoami: %q", out)
	}
	if out, err := run(with("command", `(Get-ScheduledTask | Where-Object TaskName -like 'imas-*').Count; (Get-ChildItem $env:ProgramData -Filter 'imas-appdeploy-*').Count`)); err != nil || strings.Join(strings.Fields(out), " ") != "0 0" {
		t.Fatalf("become left a task or a directory: %q %v", out, err)
	}
	// Cancel in the middle of a become run still cleans up.
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	_, err = winrmAction{}.Run(ctx, env, with("command", "Start-Sleep -Seconds 120", "become", map[string]any{"enabled": true}))
	if err == nil {
		t.Fatal("cancelled become succeeded")
	}
	if out, err := run(with("command", `(Get-ScheduledTask | Where-Object TaskName -like 'imas-*').Count; (Get-ChildItem $env:ProgramData -Filter 'imas-appdeploy-*').Count`)); err != nil || strings.Join(strings.Fields(out), " ") != "0 0" {
		t.Fatalf("cancel left a task or a directory: %q %v", out, err)
	}
}

// TestRealWinRMStdin checks how stdin reaches a command over WinRM, which the
// upload and the become flow depend on. Each case has its own short deadline.
func TestRealWinRMStdin(t *testing.T) {
	e := realEnv(t, "IMAS_REQUIRE_REAL_WINRM", "IMAS_TEST_WINRM_HOST", "IMAS_TEST_WINRM_USER", "IMAS_TEST_WINRM_PASSWORD", "IMAS_TEST_WINRM_CA")
	a := winrmArgs{User: e["IMAS_TEST_WINRM_USER"], Password: e["IMAS_TEST_WINRM_PASSWORD"], Auth: "ntlm"}
	if err := a.normalize(); err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(e["IMAS_TEST_WINRM_CA"])
	if err != nil {
		t.Fatal(err)
	}
	c, err := a.client(ca, e["IMAS_TEST_WINRM_HOST"])
	if err != nil {
		t.Fatal(err)
	}
	r := &winrmRun{do: clientDo(c)}
	defer func(old string) { winrmPollTimeout = old }(winrmPollTimeout)
	for _, op := range []string{"PT3S", "PT5S", "PT10S", "PT30S"} {
		winrmPollTimeout = op
		c, err := a.client(ca, e["IMAS_TEST_WINRM_HOST"])
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		out, errOut, code, err := (&winrmRun{do: clientDo(c)}).exec(ctx, psLine(`$x=[Console]::In.ReadLine(); Write-Output "got:$x"`), "abc\r\n")
		cancel()
		t.Logf("poll %s: out=%q err=%q code=%d error=%v", op, out, cleanCLIXML(errOut), code, err)
	}
	for name, tc := range map[string]struct{ line, stdin, want string }{
		"findstr":    {`findstr.exe ".*"`, "abc\r\n", "abc"},
		"readline":   {psLine(`$x=[Console]::In.ReadLine(); Write-Output "got:$x"`), "abc\r\n", "got:abc"},
		"readtoend":  {psLine(`$x=[Console]::In.ReadToEnd(); Write-Output "got:$($x.Trim())"`), "abc\r\n", "got:abc"},
		"input":      {psLine(`$x=@($input) -join ''; Write-Output "got:$x"`), "abc\r\n", "got:abc"},
		"readline-2": {psLine(`$a=[Console]::In.ReadLine(); $b=[Console]::In.ReadLine(); Write-Output "got:$a$b"`), "a\r\nb\r\n", "got:ab"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			out, errOut, code, err := r.exec(ctx, tc.line, tc.stdin)
			t.Logf("out=%q err=%q code=%d error=%v", out, cleanCLIXML(errOut), code, err)
			if err != nil || !strings.Contains(out, tc.want) {
				t.Fail()
			}
		})
	}
}
