package gossx

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
)

type summary struct {
	Summary struct {
		Tests  int `json:"test-count"`
		Failed int `json:"failed-count"`
	} `json:"summary"`
	Results []struct {
		Type       string `json:"resource-type"`
		Successful bool   `json:"successful"`
	} `json:"results"`
}

func run(t *testing.T, file string, vars map[string]any) (Result, summary) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Run(ctx, Args{Gossfile: file, Vars: vars})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var s summary
	if err := json.Unmarshal(res.Report, &s); err != nil {
		t.Fatalf("report is not JSON: %v\n%s", err, res.Report)
	}
	return res, s
}

func TestPassAndFail(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "present.txt")
	if err := os.WriteFile(present, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := map[string]any{"present": present, "absent": filepath.Join(dir, "absent.txt")}
	res, s := run(t, `
file:
  '{{ .Vars.present }}':
    exists: true
    contains: [hello]
  '{{ .Vars.absent }}':
    exists: false
`, vars)
	if !res.Passed || s.Summary.Tests != 3 || s.Summary.Failed != 0 {
		t.Errorf("passing file: %+v %+v", res.Passed, s.Summary)
	}

	res, s = run(t, `
file:
  '{{ .Vars.absent }}':
    exists: true
  '{{ .Vars.present }}':
    exists: true
`, vars)
	if res.Passed || s.Summary.Failed == 0 || s.Summary.Tests == 0 {
		t.Errorf("a failed check must not pass: %+v %+v", res.Passed, s.Summary)
	}
}

func TestActionFailsWhenValidationFails(t *testing.T) {
	with, _ := json.Marshal(map[string]any{"gossfile": "file:\n  /definitely/not/here:\n    exists: true\n"})
	r := actions.Run(context.Background(), actions.Request{Action: "goss", With: with})
	if r.ExitCode == 0 || r.Error == "" || len(r.Output) == 0 {
		t.Errorf("a failed validation is a failed job with the report: %+v", r)
	}
	with, _ = json.Marshal(map[string]any{"gossfile": "file:\n  " + os.DevNull + ":\n    exists: true\n"})
	if runtime.GOOS == "windows" {
		with, _ = json.Marshal(map[string]any{"gossfile": "file:\n  '" + os.Getenv("SystemRoot") + "':\n    exists: true\n"})
	}
	r = actions.Run(context.Background(), actions.Request{Action: "goss", With: with})
	if r.ExitCode != 0 || r.Error != "" {
		t.Errorf("a passing validation: %+v", r)
	}
	r = actions.Run(context.Background(), actions.Request{Action: "goss", With: []byte(`{"gossfile":"x","other":1}`)})
	if r.ExitCode == 0 {
		t.Error("unknown field accepted")
	}
}

func TestBadInput(t *testing.T) {
	for name, a := range map[string]Args{
		"empty":        {Gossfile: "  "},
		"not yaml":     {Gossfile: "file: [unclosed"},
		"no tests":     {Gossfile: "{}"},
		"unknown var":  {Gossfile: "file:\n  '{{ .Vars.nope }}':\n    exists: true\n"},
		"bad template": {Gossfile: "file:\n  '{{ .Vars.x':\n    exists: true\n"},
	} {
		if res, err := Run(context.Background(), a); err == nil {
			t.Errorf("%s: no error, passed=%v", name, res.Passed)
		}
	}
}

func TestVarValuesAreNotEchoed(t *testing.T) {
	const secret = "Sup3rS3cretValue"
	// A template that fails while a variable is in scope, and a file that
	// does not parse after the variable is rendered into it.
	for _, f := range []string{
		"file:\n  \"{{ .Vars.s }}\": [unclosed\n",
		"{{ .Vars.s }}: [\n",
	} {
		_, err := Run(context.Background(), Args{Gossfile: f, Vars: map[string]any{"s": secret}})
		if err == nil {
			t.Fatalf("no error for %q", f)
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error echoes a variable: %v", err)
		}
	}
}

func TestGossfileIsRemoved(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)
	run(t, "file:\n  "+quote(os.TempDir())+":\n    exists: true\n", nil)
	left, _ := os.ReadDir(tmp)
	if len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	// And on a failure before validation.
	Run(context.Background(), Args{Gossfile: "file: [unclosed"})
	if left, _ = os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("left behind after an error: %v", left)
	}
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func TestDeadline(t *testing.T) {
	cmd := "sleep 3"
	if runtime.GOOS == "windows" {
		cmd = "ping -n 4 127.0.0.1"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Run(ctx, Args{Gossfile: "command:\n  slow:\n    exec: " + quote(cmd) + "\n    exit-status: 0\n    timeout: 60000\n"})
	if err == nil || !strings.Contains(err.Error(), "timed out") || time.Since(start) > 5*time.Second {
		t.Errorf("err = %v after %v", err, time.Since(start))
	}
}

// One test per resource type. They run on Linux and on Windows; which ones
// pass on Windows is recorded in docs/B.md.
func TestResourceTypes(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "pong") }))
	defer srv.Close()
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	echo := "echo hello"
	exit3 := "exit 3"

	cases := []struct {
		name, file string
		vars       map[string]any
	}{
		{"file", "file:\n  '{{ .Vars.exe }}':\n    exists: true\n    filetype: file\n", nil},
		{"command", "command:\n  echo:\n    exec: '{{ .Vars.echo }}'\n    exit-status: 0\n    stdout: [hello]\n  fails:\n    exec: '{{ .Vars.exit3 }}'\n    exit-status: 3\n", nil},
		{"port", "port:\n  tcp:{{ .Vars.port }}:\n    listening: true\n    ip: [127.0.0.1]\n  tcp:1:\n    listening: false\n", nil},
		{"addr", "addr:\n  tcp://127.0.0.1:{{ .Vars.port }}:\n    reachable: true\n    timeout: 2000\n", nil},
		{"http", "http:\n  '{{ .Vars.url }}':\n    status: 200\n    body: [pong]\n    timeout: 5000\n", nil},
		{"dns", "dns:\n  localhost:\n    resolvable: true\n    timeout: 5000\n", nil},
		{"process", "process:\n  '{{ .Vars.proc }}':\n    running: true\n", nil},
		{"user", "user:\n  '{{ .Vars.user }}':\n    exists: true\n", nil},
		{"group", "group:\n  '{{ .Vars.group }}':\n    exists: true\n", nil},
		{"interface", "interface:\n  '{{ .Vars.iface }}':\n    exists: true\n", nil},
		{"kernel-param", "kernel-param:\n  kernel.ostype:\n    value: Linux\n", nil},
		{"matching", "matching:\n  one:\n    content: 1\n    matches: 1\n", nil},
	}
	iface := ""
	if ifs, _ := net.Interfaces(); len(ifs) > 0 {
		iface = ifs[0].Name
	}
	group := "root"
	if g, err := user.LookupGroupId(me.Gid); err == nil {
		group = g.Name
	}
	procName := filepath.Base(exe) // Windows process names keep the .exe
	vars := map[string]any{"exe": exe, "echo": echo, "exit3": exit3, "port": port, "url": srv.URL,
		"proc": procName, "user": me.Username, "group": group, "iface": iface}
	if runtime.GOOS == "windows" {
		vars["user"] = strings.TrimPrefix(me.Username, me.Username[:strings.LastIndex(me.Username, `\`)+1])
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.name == "kernel-param" && runtime.GOOS != "linux" {
				t.Skip("kernel parameters are a Linux resource")
			}
			if c.name == "port" && runtime.GOOS == "windows" {
				// goss finds no listener on Windows, so the type is refused.
				_, err := Run(context.Background(), Args{Gossfile: c.file, Vars: vars})
				if err == nil || !strings.Contains(err.Error(), "not supported on windows") {
					t.Fatalf("port on windows: %v", err)
				}
				return
			}
			res, s := run(t, c.file, vars)
			if !res.Passed {
				t.Errorf("%s on %s: %d of %d failed\n%s", c.name, runtime.GOOS, s.Summary.Failed, s.Summary.Tests, res.Report)
			}
		})
	}
}

func TestCheckSupported(t *testing.T) {
	file := "{{ .Vars.t }}:\n  x:\n    y: 1\n"
	for _, c := range []struct {
		goos, t string
		refused bool
	}{
		{"windows", "port", true}, {"windows", "package", true}, {"windows", "service", true},
		{"windows", "mount", true}, {"windows", "kernel-param", true},
		{"windows", "file", false}, {"windows", "command", false}, {"windows", "process", false},
		{"linux", "port", false}, {"linux", "service", false},
	} {
		err := checkSupported(c.goos, file, `{"t":"`+c.t+`"}`)
		if (err != nil) != c.refused {
			t.Errorf("%s %s: err = %v", c.goos, c.t, err)
		}
	}
}
