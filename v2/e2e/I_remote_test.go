// Stream I end-to-end: appdeploy's remote actions through jobctl and the real
// agent. The servers are those of .github/workflows/v2-D.yml; without their
// variables a test is skipped, unless IMAS_REQUIRE_REAL_SSH or
// IMAS_REQUIRE_REAL_WINRM is 1.
package e2e

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func realServer(t *testing.T, require, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		if os.Getenv(require) == "1" {
			t.Fatalf("%s is not set, and this run needs the real server", name)
		}
		t.Skip(name + " is not set")
	}
	return v
}

func copyInto(t *testing.T, bundle, name, from string) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// noSecret fails if the secret is in the log, the result or a state file.
func noSecret(t *testing.T, e *Env, res *Result, log, secret string) {
	t.Helper()
	if strings.Contains(log+res.Body.Stdout+res.Body.Stderr+res.Body.Error+string(res.Body.Output), secret) {
		t.Error("a secret is in the log or the result")
	}
	notInState(t, e, secret)
}

func TestIRemoteSSH(t *testing.T) {
	addr := realServer(t, "IMAS_REQUIRE_REAL_SSH", "IMAS_TEST_SSH_ADDR")
	user := realServer(t, "IMAS_REQUIRE_REAL_SSH", "IMAS_TEST_SSH_PWUSER")
	password := realServer(t, "IMAS_REQUIRE_REAL_SSH", "IMAS_TEST_SSH_PWUSER_PASSWORD")
	key, err := os.ReadFile(realServer(t, "IMAS_REQUIRE_REAL_SSH", "IMAS_TEST_SSH_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	e := New(t, "-allow", "appdeploy,ssh")
	bundle := bundleDir(t, e, "app", `name: Remote
jobs:
  - name: a
    steps:
      - name: who
        uses: ssh
        output: who
        with:
          hosts: "{{ params.url }}"
          user: `+user+`
          key: "{{ params.token }}"
          known_hosts: known_hosts
          upload: {src: up.txt, dest: /tmp/imas-i-up.txt, mode: "0644"}
          command: id -un; cat /tmp/imas-i-up.txt; rm /tmp/imas-i-up.txt
          become: {enabled: true, password: "{{ params.dsn }}"}
`)
	copyInto(t, bundle, "known_hosts", realServer(t, "IMAS_REQUIRE_REAL_SSH", "IMAS_TEST_SSH_KNOWN_HOSTS"))
	if err := os.WriteFile(filepath.Join(bundle, "up.txt"), []byte("uploaded-by-job\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, log := appdeployJob(t, e, bundle, "run", 120, map[string]string{"dest": e.Dir, "url": addr},
		map[string]string{"token": string(key), "dsn": password})
	if res == nil || res.Status != "succeeded" {
		t.Fatalf("%+v %s", res, log)
	}
	for _, w := range []string{"root", "uploaded-by-job"} {
		if !strings.Contains(string(res.Body.Output), w) {
			t.Errorf("output lacks %q: %s", w, res.Body.Output)
		}
	}
	noSecret(t, e, res, log, password)
	noSecret(t, e, res, log, strings.Split(string(key), "\n")[1])
}

func TestIRemoteWinRM(t *testing.T) {
	host := realServer(t, "IMAS_REQUIRE_REAL_WINRM", "IMAS_TEST_WINRM_HOST")
	user := realServer(t, "IMAS_REQUIRE_REAL_WINRM", "IMAS_TEST_WINRM_USER")
	password := realServer(t, "IMAS_REQUIRE_REAL_WINRM", "IMAS_TEST_WINRM_PASSWORD")
	steps := `
      - name: remote
        uses: winrm
        output: remote
        with:
          hosts: "{{ params.url }}"
          user: ` + user + `
          password: "{{ params.token }}"
          ca_file: ca.pem
          command: Write-Output remote-ran
          become: {enabled: true}
`
	allow := "appdeploy,winrm"
	if runtime.GOOS == "windows" {
		allow += ",windows_shell"
		steps = `
      - name: local
        uses: windows_shell
        output: local
        with:
          command: Write-Output local-ran` + steps
	}
	e := New(t, "-allow", allow)
	bundle := bundleDir(t, e, "app", "name: Remote\njobs:\n  - name: a\n    steps:"+steps)
	copyInto(t, bundle, "ca.pem", realServer(t, "IMAS_REQUIRE_REAL_WINRM", "IMAS_TEST_WINRM_CA"))
	res, log := appdeployJob(t, e, bundle, "run", 300, map[string]string{"dest": e.Dir, "url": host},
		map[string]string{"token": password})
	if res == nil || res.Status != "succeeded" {
		t.Fatalf("%+v %s", res, log)
	}
	want := []string{"remote-ran"}
	if runtime.GOOS == "windows" {
		want = append(want, "local-ran")
	}
	for _, w := range want {
		if !strings.Contains(string(res.Body.Output), w) {
			t.Errorf("output lacks %q: %s", w, res.Body.Output)
		}
	}
	noSecret(t, e, res, log, password)
}

// windows_shell is refused elsewhere before any step runs.
func TestIRemoteWindowsShellRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("windows_shell runs here")
	}
	e := New(t, "-allow", "appdeploy,shell,windows_shell")
	marker := e.Path("ran")
	bundle := bundleDir(t, e, "app", `name: Remote
jobs:
  - name: a
    steps:
      - name: first
        uses: shell
        with: {command: "touch '`+marker+`'"}
      - name: second
        uses: windows_shell
        with: {command: Write-Output x}
`)
	res, log := appdeployJob(t, e, bundle, "run", 60, map[string]string{"dest": e.Dir}, nil)
	if res == nil || res.Status != "failed" {
		t.Fatalf("%+v %s", res, log)
	}
	if exists(marker) {
		t.Fatal("a step ran before the refusal")
	}
}
