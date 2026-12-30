// Stream I end-to-end: appdeploy through jobctl and the real agent binary, with
// the real shell, template, http and run_sql steps, on Linux and Windows.
package e2e

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

const token = "tok-9f8e7d6c5b4a-secret"

// bundleDir writes an app deploy bundle with one "install" workflow.
func bundleDir(t *testing.T, e *Env, name, workflow string) string {
	t.Helper()
	dir := e.Path(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := `name: e2e
version: 1.0.0
default_workflow: install
params:
  dest: {type: string, required: true}
  url: {type: string}
  token: {type: string}
  dsn: {type: string}
workflows:
  install: install.yaml
`
	for file, content := range map[string]string{
		"manifest.yaml": manifest,
		"install.yaml":  workflow,
		"app.conf.j2":   "greeting=hello\ndest={{ params.dest }}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// appdeployJob runs one appdeploy job; secrets are name to value.
func appdeployJob(t *testing.T, e *Env, bundle, mode string, timeout int, params, secrets map[string]string) (*Result, string) {
	t.Helper()
	spec := "type: appdeploy\ntimeout_seconds: " + strconv.Itoa(timeout) + "\nbundle_dir: " + filepath.Base(bundle) +
		"\npayload:\n  mode: " + mode + "\n  params:\n"
	for k, v := range params {
		spec += "    " + k + ": " + quoteYAML(v) + "\n"
	}
	args := []string{"-spec", e.Write(filepath.Base(bundle)+"-"+mode+".yaml", spec)}
	for k, v := range secrets {
		args = append(args, "-secret", k+"=@"+e.Write("secret-"+k, v))
	}
	record, _ := e.Job(args...)
	for k := range secrets { // the test's own copy is not a leak
		if err := os.Remove(e.Path("secret-" + k)); err != nil {
			t.Fatal(err)
		}
	}
	return e.Deliver(record)
}

// noSecret fails if the secret is in the log, the result or a state file.
func noSecret(t *testing.T, e *Env, res *Result, log, secret string) {
	t.Helper()
	if strings.Contains(log+res.Body.Stdout+res.Body.Stderr+res.Body.Error+string(res.Body.Output), secret) {
		t.Error("a secret is in the log or the result")
	}
	notInState(t, e, secret)
}

// notInState fails if the secret is in any file the agent keeps.
func notInState(t *testing.T, e *Env, secret string) {
	t.Helper()
	err := filepath.WalkDir(e.Path("state"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), secret) {
			t.Errorf("a secret is in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestIAppDeployRunAndPlan(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"ready":true}`))
	}))
	defer srv.Close()

	workflow := `name: Install
jobs:
  - name: prepare
    steps:
      - name: greet
        uses: shell
        output: greeted
        with:
          command: echo from-shell
      - name: config
        uses: template
        with:
          src: app.conf.j2
          dest: "{{ params.dest }}/app.conf"
  - name: check
    needs: [prepare]
    steps:
      - name: probe
        uses: http
        output: probed
        with:
          url: "{{ params.url }}"
          headers:
            Authorization: "Bearer {{ params.token }}"
          expect_status: [200]
`
	allow := "appdeploy,shell,template,http"
	dsn := os.Getenv("IMAS_TEST_POSTGRES_DSN")
	if dsn != "" {
		allow += ",run_sql"
		workflow += `      - name: query
        uses: run_sql
        output: rows
        with:
          driver: postgres
          dsn: "{{ params.dsn }}"
          query: select 41 + 1 as answer
`
	}
	e := New(t, "-allow", allow)
	bundle := bundleDir(t, e, "app", workflow)
	// A space, and on Windows backslashes, in a parameter.
	dest := e.Path("out dir")
	if err := os.MkdirAll(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	params := map[string]string{"dest": dest, "url": srv.URL}
	secrets := map[string]string{"token": token}
	if dsn != "" {
		secrets["dsn"] = dsn
	}

	res, log := appdeployJob(t, e, bundle, "plan", 120, params, secrets)
	if res == nil || res.Status != "succeeded" {
		t.Fatalf("plan: %+v %s", res, log)
	}
	if _, err := os.Stat(filepath.Join(dest, "app.conf")); err == nil || hits.Load() != 0 {
		t.Fatalf("plan ran a step (%d requests)", hits.Load())
	}

	res, log = appdeployJob(t, e, bundle, "run", 180, params, secrets)
	if res == nil || res.Status != "succeeded" {
		t.Fatalf("run: %+v %s", res, log)
	}
	out := string(res.Body.Output)
	want := []string{"from-shell", "ready"}
	if dsn != "" {
		want = append(want, `answer`)
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q: %s", w, out)
		}
	}
	conf, err := os.ReadFile(filepath.Join(dest, "app.conf"))
	if err != nil || !strings.Contains(string(conf), "dest="+dest) {
		t.Errorf("app.conf: %q %v", conf, err)
	}
	for name, secret := range secrets {
		if strings.Contains(log, secret) || strings.Contains(out+res.Body.Stdout+res.Body.Stderr+res.Body.Error, secret) {
			t.Errorf("the secret %s is in the log or the result", name)
		}
		notInState(t, e, secret)
	}
	if d := jobDirs(t, e); len(d) != 0 {
		t.Fatalf("job directory left behind: %v", d)
	}
}

// A step action outside the allowlist stops the job before any step runs.
func TestIAppDeployAllowlist(t *testing.T) {
	e := New(t, "-allow", "appdeploy,shell")
	marker := e.Path("ran")
	write := "echo x > '" + marker + "'"
	bundle := bundleDir(t, e, "app", `name: Install
jobs:
  - name: a
    steps:
      - name: mark
        uses: shell
        with:
          command: `+quoteYAML(write)+`
      - name: probe
        uses: http
        with:
          url: http://127.0.0.1:1/
`)
	res, log := appdeployJob(t, e, bundle, "run", 60, map[string]string{"dest": e.Dir}, nil)
	if res == nil || res.Status != "failed" || !strings.Contains(res.Body.Error, "http") {
		t.Fatalf("%+v %s", res, log)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a step ran although a later one is not allowed")
	}
}

// Check 3 for appdeploy: a timeout leaves no grandchild and no job directory.
func TestIAppDeployTimeout(t *testing.T) {
	e := New(t, "-allow", "appdeploy,shell")
	pidFile := e.Path("pid")
	command, timeout := "sleep 60 & echo $! > '"+pidFile+"'; wait", 5
	if runtime.GOOS == "windows" {
		command = "$p = Start-Process -FilePath ping -ArgumentList '-n','60','127.0.0.1' -PassThru -WindowStyle Hidden; Set-Content -Path '" + pidFile + "' -Value $p.Id; Wait-Process -Id $p.Id"
		timeout = 25
	}
	bundle := bundleDir(t, e, "app", `name: Install
jobs:
  - name: a
    steps:
      - name: slow
        uses: shell
        with:
          command: `+quoteYAML(command)+"\n")
	res, log := appdeployJob(t, e, bundle, "run", timeout, map[string]string{"dest": e.Dir}, nil)
	if res == nil || res.Status != "timed_out" {
		t.Fatalf("%+v %s", res, log)
	}
	WaitGone(t, readPID(t, pidFile))
	if d := jobDirs(t, e); len(d) != 0 {
		t.Fatalf("job directory left behind: %v", d)
	}
}
