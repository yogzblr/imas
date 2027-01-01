// Stream B end-to-end: http, run_sql and goss through jobctl and the real agent
// binary, on Linux and Windows.
package e2e

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func resultOutput(t *testing.T, res *Result) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(res.Body.Output, &out); err != nil {
		t.Fatalf("output is not JSON: %v (%s)", err, res.Body.Output)
	}
	return out
}

func TestBHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			w.WriteHeader(503)
		}
		w.Write([]byte(`{"state":{"ok":true}}`))
	}))
	defer srv.Close()
	e := New(t, "-allow", "http")

	spec := e.Write("ok.yaml", "type: action\ntimeout_seconds: 30\npayload:\n  action: http\n  with:\n    url: "+srv.URL+"/good\n    expect_status: [200]\n    body_contains: ok\n    extract:\n      ok: state.ok\n")
	record, _ := e.Job("-spec", spec)
	res, _ := e.Deliver(record)
	if res == nil || res.Status != "succeeded" {
		t.Fatalf("%+v", res)
	}
	if out := resultOutput(t, res); out["extracted"].(map[string]any)["ok"] != "true" {
		t.Errorf("output %v", out)
	}

	spec = e.Write("bad.yaml", "type: action\ntimeout_seconds: 30\npayload:\n  action: http\n  with:\n    url: "+srv.URL+"/bad\n    expect_status: [200]\n")
	record, _ = e.Job("-spec", spec)
	res, _ = e.Deliver(record)
	if res == nil || res.Status != "failed" || !strings.Contains(res.Body.Error, "not an expected status") {
		t.Fatalf("%+v", res)
	}
	if out := resultOutput(t, res); out["status"] != float64(503) {
		t.Errorf("a failed expectation keeps the response: %v", out)
	}

	// An option that skips verification does not exist: the schema refuses it.
	spec = e.Write("insecure.yaml", "type: action\npayload:\n  action: http\n  with:\n    url: https://127.0.0.1:1/\n    insecure_skip_verify: true\n")
	if out, errOut, err := e.Run(e.Ctl, "job", "-spec", spec, "-out", e.Path("insecure.json")); err == nil {
		t.Errorf("jobctl accepted an unknown option: %s%s", out, errOut)
	}
}

// Check 5 for http: a header and a body marked as secret appear in no log, state
// file or error of the agent.
func TestBHTTPSecretsStayOut(t *testing.T) {
	const token, body = "Bearer tok3n-e2e-secret", "body-e2e-secret"
	e := New(t, "-allow", "http")
	spec := e.Write("s.yaml", "type: action\ntimeout_seconds: 5\npayload:\n  action: http\n  with:\n    method: POST\n    url: http://user:pw-e2e-secret@127.0.0.1:1/x\n    headers:\n      Authorization: "+token+"\n    body: "+body+"\n")
	record, _ := e.Job("-spec", spec)
	res, log := e.Deliver(record)
	if res == nil || res.Status != "failed" {
		t.Fatalf("%+v", res)
	}
	all := log + res.Body.Error + res.Body.Stderr + res.Body.Stdout
	entries, _ := os.ReadDir(e.Dir)
	for _, ent := range entries {
		// The spec and the job record are the test's own input.
		if ent.IsDir() || ent.Name() == "s.yaml" || strings.HasPrefix(ent.Name(), "job-") {
			continue
		}
		b, _ := os.ReadFile(e.Path(ent.Name()))
		all += string(b)
	}
	for _, s := range []string{"tok3n-e2e-secret", body, "pw-e2e-secret"} {
		if strings.Contains(all, s) {
			t.Errorf("%q leaked", s)
		}
	}
}

func TestBRunSQL(t *testing.T) {
	dsn := os.Getenv("IMAS_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("IMAS_TEST_POSTGRES_DSN must be set in CI")
		}
		t.Skip("IMAS_TEST_POSTGRES_DSN is not set")
	}
	e := New(t, "-allow", "run_sql")
	spec := e.Write("sql.yaml", "type: action\ntimeout_seconds: 30\npayload:\n  action: run_sql\n  with:\n    dsn: \""+dsn+"\"\n    query: \"SELECT $1::int AS n, $2::text AS s\"\n    params: [41, \"x\"]\n")
	record, _ := e.Job("-spec", spec)
	res, _ := e.Deliver(record)
	if res == nil || res.Status != "succeeded" {
		t.Fatalf("%+v", res)
	}
	out := resultOutput(t, res)
	rows := out["rows"].([]any)
	if out["row_count"] != float64(1) || rows[0].(map[string]any)["n"] != float64(41) {
		t.Errorf("output %v", out)
	}

	// A failing statement fails the job, and the DSN is not in the result or the log.
	spec = e.Write("sqlbad.yaml", "type: action\ntimeout_seconds: 30\npayload:\n  action: run_sql\n  with:\n    dsn: \""+dsn+"\"\n    query: \"SELECT * FROM imas_no_such_table\"\n")
	record, _ = e.Job("-spec", spec)
	res, log := e.Deliver(record)
	if res == nil || res.Status != "failed" {
		t.Fatalf("%+v", res)
	}
	if pw := passwordOf(dsn); pw != "" && (strings.Contains(log, pw) || strings.Contains(res.Body.Error, pw)) {
		t.Error("the password leaked")
	}
}

func passwordOf(dsn string) string {
	rest, ok := strings.CutPrefix(dsn, "postgres://")
	if !ok {
		return ""
	}
	cred, _, _ := strings.Cut(rest, "@")
	_, pw, _ := strings.Cut(cred, ":")
	return pw
}

func TestBGoss(t *testing.T) {
	e := New(t, "-allow", "goss")
	present := e.Write("present.txt", "hello")
	good := e.Write("good.yaml", "type: action\ntimeout_seconds: 60\npayload:\n  action: goss\n  with:\n    gossfile: |\n      file:\n        {{ .Vars.path }}:\n          exists: true\n          contains: [hello]\n    vars:\n      path: "+present+"\n")
	record, _ := e.Job("-spec", good)
	res, _ := e.Deliver(record)
	if res == nil || res.Status != "succeeded" {
		t.Fatalf("%+v", res)
	}
	if out := resultOutput(t, res); out["passed"] != true {
		t.Errorf("output %v", out)
	}

	bad := e.Write("bad.yaml", "type: action\ntimeout_seconds: 60\npayload:\n  action: goss\n  with:\n    gossfile: |\n      file:\n        {{ .Vars.path }}:\n          exists: true\n    vars:\n      path: "+e.Path("nothing-here")+"\n")
	record, _ = e.Job("-spec", bad)
	res, _ = e.Deliver(record)
	if res == nil || res.Status != "failed" || !strings.Contains(res.Body.Error, "validation failed") {
		t.Fatalf("%+v", res)
	}
	if out := resultOutput(t, res); out["passed"] != false {
		t.Errorf("output %v", out)
	}
}

// Check 4 for B's actions: not on the allowlist, nothing runs.
func TestBAllowlist(t *testing.T) {
	e := New(t, "-allow", "shell")
	for _, name := range []string{"http", "goss", "run_sql"} {
		with := map[string]string{
			"http":    "url: http://127.0.0.1:1/",
			"goss":    "gossfile: \"command:\\n  x:\\n    exec: true\\n    exit-status: 0\\n\"",
			"run_sql": "dsn: \"postgres://u@127.0.0.1:1/d\"\n    query: \"SELECT 1\"",
		}[name]
		spec := e.Write(name+"-denied.yaml", "type: action\npayload:\n  action: "+name+"\n  with:\n    "+with+"\n")
		record, _ := e.Job("-spec", spec)
		res, _ := e.Deliver(record)
		if res == nil || res.Status != "failed" || !strings.Contains(res.Body.Error, "not allowed") {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

// The agent's own port check on Windows: an open port is not reported as closed,
// and a type that does not work there is still refused.
func TestBGossWindowsChecks(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)

	e := New(t, "-allow", "goss")
	for name, c := range map[string]struct{ gossfile, status, say string }{
		"open":   {"port:\n        tcp:" + port + ":\n          listening: true\n", "succeeded", ""},
		"closed": {"port:\n        tcp:" + port + ":\n          listening: false\n", "failed", "validation failed"},
		"mount":  {"mount:\n        /:\n          exists: true\n", "failed", "not supported on windows"},
		// PowerShell, started with the executor's reduced environment.
		"feature": {"windows-feature:\n        PowerShell:\n          installed: true\n", "succeeded", ""},
	} {
		spec := e.Write(name+".yaml", "type: action\ntimeout_seconds: 120\npayload:\n  action: goss\n  with:\n    gossfile: |\n      "+c.gossfile)
		record, _ := e.Job("-spec", spec)
		res, _ := e.Deliver(record)
		if res == nil || res.Status != c.status || !strings.Contains(res.Body.Error, c.say) {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

// run_sql against the other databases, where a server is given.
func TestIRunSQLOtherDrivers(t *testing.T) {
	for driver, env := range map[string]string{"mysql": "IMAS_TEST_MYSQL_DSN", "sqlserver": "IMAS_TEST_MSSQL_DSN"} {
		t.Run(driver, func(t *testing.T) {
			dsn := os.Getenv(env)
			if dsn == "" {
				for _, d := range strings.Split(os.Getenv("IMAS_REQUIRE_SQL"), ",") {
					if strings.TrimSpace(d) == driver {
						t.Fatal(env + " must be set")
					}
				}
				t.Skip(env + " is not set")
			}
			e := New(t, "-allow", "run_sql")
			spec := e.Write("sql.yaml", "type: action\ntimeout_seconds: 30\npayload:\n  action: run_sql\n  with:\n    driver: "+driver+"\n    dsn: "+quoteYAML(dsn)+"\n    query: SELECT 41 + 1 AS answer\n")
			record, _ := e.Job("-spec", spec)
			res, log := e.Deliver(record)
			if res == nil || res.Status != "succeeded" {
				t.Fatalf("%+v %s", res, log)
			}
			if out := resultOutput(t, res); out["row_count"] != float64(1) {
				t.Errorf("output %v", out)
			}
			if strings.Contains(log, dsn) {
				t.Error("the DSN is in the log")
			}
		})
	}
}
