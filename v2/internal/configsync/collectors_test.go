package configsync

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// Check 7 against the real collectors. The binaries are named by
// IMAS_TEST_FLUENTBIT, IMAS_TEST_ALLOY and IMAS_TEST_OTELCOL; the workflow
// downloads pinned versions and checks their SHA-256 first. Without them the
// test skips, unless IMAS_REQUIRE_COLLECTORS=1 (as in CI), when it fails.
//
// On Linux Fluent Bit and the Collector are reloaded with SIGHUP. Windows has
// no signal: Fluent Bit is reloaded with POST /api/v2/reload, and the Collector,
// which has no reload at all there, is restarted by a small service wrapper the
// test plays (restarter), which is what a Windows service wrapper does.

func collectorBinaries(t *testing.T) (fb, alloy, otel string) {
	t.Helper()
	fb, alloy, otel = os.Getenv("IMAS_TEST_FLUENTBIT"), os.Getenv("IMAS_TEST_ALLOY"), os.Getenv("IMAS_TEST_OTELCOL")
	if fb == "" || alloy == "" || otel == "" {
		if os.Getenv("IMAS_REQUIRE_COLLECTORS") == "1" {
			t.Fatal("IMAS_TEST_FLUENTBIT, IMAS_TEST_ALLOY and IMAS_TEST_OTELCOL must be set")
		}
		t.Skip("set IMAS_TEST_FLUENTBIT, IMAS_TEST_ALLOY and IMAS_TEST_OTELCOL to run against real collectors")
	}
	return
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// restarter runs a collector until the test ends, and can run it again.
type restarter struct {
	t    *testing.T
	bin  string
	args []string
	log  string
	mu   sync.Mutex
	cmd  *exec.Cmd
}

func (r *restarter) run() {
	log, err := os.OpenFile(r.log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		r.t.Error(err)
		return
	}
	defer log.Close() // the child has its own handle
	cmd := exec.Command(r.bin, r.args...)
	cmd.Env = os.Environ()
	cmd.SysProcAttr = childAttr()
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		r.t.Error(err)
		return
	}
	r.cmd = cmd
}

func (r *restarter) stop() {
	if r.cmd != nil {
		r.cmd.Process.Kill()
		r.cmd.Wait()
		r.cmd = nil
	}
}

// restart stops the collector and starts it again.
func (r *restarter) restart() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stop()
	r.run()
}

// pid is the current process's.
func (r *restarter) pid() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cmd.Process.Pid
}

// start runs a collector until the test ends.
func start(t *testing.T, name string, bin string, args ...string) *restarter {
	t.Helper()
	r := &restarter{t: t, bin: bin, args: args, log: filepath.Join(t.TempDir(), name+".log")}
	r.run()
	t.Cleanup(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.stop()
		if t.Failed() {
			data, _ := os.ReadFile(r.log)
			t.Logf("%s log:\n%s", name, tail(string(data), 3000))
		}
	})
	return r
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

func waitHTTP(t *testing.T, method, url string, want int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		req, _ := http.NewRequest(method, url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == want {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s %s: no %d in time (last: %v)", method, url, want, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func hotReloadCount(t *testing.T, port int) int {
	t.Helper()
	// Fluent Bit's HTTP server is down for a moment while it reloads.
	var resp *http.Response
	var err error
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if resp, err = http.Get(fmt.Sprintf("http://127.0.0.1:%d/api/v2/reload", port)); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var n int
	if _, err := fmt.Sscanf(string(b), `{"hot_reload_count":%d}`, &n); err != nil {
		t.Fatalf("reload counter: %q", b)
	}
	return n
}

const (
	// The dummy input exists on every system; the cpu input is not in the
	// Windows build.
	fbIn  = "[INPUT]\n    Name  dummy\n    Tag   t\n    Rate  %d\n"
	fbOut = "[OUTPUT]\n    Name  null\n    Match *\n"
)

func alloyV(extra string) string {
	return "prometheus.exporter.self \"me\" { }\n" + extra
}

func otelBase(port int) string {
	return fmt.Sprintf("extensions:\n  health_check:\n    endpoint: 127.0.0.1:%d\nreceivers:\n  nop:\nexporters:\n  nop:\nservice:\n  extensions: [health_check]\n  pipelines:\n    traces:\n      receivers: [nop]\n      exporters: [nop]\n", port)
}

func otelExtra(verbosity string) string {
	return "exporters:\n  debug:\n    verbosity: " + verbosity + "\nservice:\n  pipelines:\n    traces:\n      exporters: [nop, debug]\n"
}

func TestRealCollectors(t *testing.T) {
	fbBin, alloyBin, otelBin := collectorBinaries(t)
	e := newEnv(t)
	root := t.TempDir()
	fbDir, alDir, otDir := filepath.Join(root, "fb.d"), filepath.Join(root, "alloy.d"), filepath.Join(root, "otel.d")
	fbPort, alPort, otPort := freePort(t), freePort(t), freePort(t)

	write := func(dir string, files map[string]string) {
		t.Helper()
		os.MkdirAll(dir, 0o755)
		for n, c := range files {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Each collector starts on a first valid set, as an installed one would.
	write(fbDir, map[string]string{"010-in.conf": fmt.Sprintf(fbIn, 1), "900-out.conf": fbOut})
	write(alDir, map[string]string{"010-a.alloy": alloyV("")})
	write(otDir, map[string]string{"010-base.yaml": otelBase(otPort), "020-extra.yaml": otelExtra("basic")})

	fbMain := filepath.Join(root, "fluent-bit.conf")
	os.WriteFile(fbMain, []byte(fmt.Sprintf("[SERVICE]\n    HTTP_Server  On\n    HTTP_Listen  127.0.0.1\n    HTTP_Port    %d\n    Health_Check On\n    Hot_Reload   On\n@INCLUDE %s\n",
		fbPort, filepath.ToSlash(filepath.Join(fbDir, "*.conf")))), 0o644)
	fbProc := start(t, "fluent-bit", fbBin, "-c", fbMain)
	start(t, "alloy", alloyBin, "run", alDir, fmt.Sprintf("--server.http.listen-addr=127.0.0.1:%d", alPort), "--storage.path="+filepath.Join(root, "alloy-data"), "--disable-reporting")
	otProc := start(t, "otelcol", otelBin, "--config="+filepath.Join(otDir, "010-base.yaml"), "--config="+filepath.Join(otDir, "020-extra.yaml"))
	fbHealth := fmt.Sprintf("http://127.0.0.1:%d/api/v1/health", fbPort)
	alBase := fmt.Sprintf("http://127.0.0.1:%d", alPort)
	otHealth := fmt.Sprintf("http://127.0.0.1:%d/", otPort)
	waitHTTP(t, "GET", fbHealth, 200)
	waitHTTP(t, "GET", alBase+"/-/healthy", 200)
	waitHTTP(t, "GET", otHealth, 200)

	// reload makes a collector read its files again: SIGHUP, or on Windows
	// (no signals) Fluent Bit's reload endpoint and a restart of the Collector,
	// asked for by an HTTP call to the test's wrapper.
	hup := func(p *restarter) settings.Step {
		return settings.Step{Command: settings.Command{"kill", "-" + strconv.Itoa(int(syscall.SIGHUP)), strconv.Itoa(p.pid())}}
	}
	fbReload, otReload := hup(fbProc), hup(otProc)
	if runtime.GOOS == "windows" {
		fbReload = settings.Step{URL: fmt.Sprintf("http://127.0.0.1:%d/api/v2/reload", fbPort), Method: "POST"}
		wrapper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			otProc.restart()
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(wrapper.Close)
		otReload = settings.Step{URL: wrapper.URL + "/restart", Method: "POST"}
	}
	e.cfg.Collectors = map[string]settings.Collector{
		"fluent-bit": {
			ConfigDir: fbDir, TimeoutSeconds: 30,
			Validate: settings.Step{Command: settings.Command{fbBin, "--dry-run", "-c", "{main}"}},
			Reload:   ptr(fbReload), Health: settings.Step{URL: fbHealth},
		},
		"alloy": {
			ConfigDir: alDir, TimeoutSeconds: 30,
			Validate: settings.Step{Command: settings.Command{alloyBin, "validate", "{dir}"}},
			Reload:   &settings.Step{URL: alBase + "/-/reload", Method: "POST"},
			// 200 only when every component is healthy: this is what shows a
			// partly applied set.
			Health: settings.Step{URL: alBase + "/-/healthy"},
		},
		"otel-collector": {
			ConfigDir: otDir, TimeoutSeconds: 30,
			Validate: settings.Step{Command: settings.Command{otelBin, "validate", "--config={file}"}},
			Reload:   ptr(otReload), Health: settings.Step{URL: otHealth},
		},
	}
	s := e.syncer()

	set := func(counter int64, version int64, fb, al, ot map[string]string) Response {
		var own []Source
		for c, files := range map[string]map[string]string{"fluent-bit": fb, "alloy": al, "otel-collector": ot} {
			for n, content := range files {
				own = append(own, Source{c, n, version, []byte(content)})
			}
		}
		return e.set(counter, nil, own)
	}
	apply := func(r Response) Request {
		t.Helper()
		e.srv.serve(r)
		if _, err := e.once(s); err != nil {
			t.Fatal(err)
		}
		if _, err := e.once(s); err != nil { // reports what happened
			t.Fatal(err)
		}
		return e.srv.last()
	}
	fbFiles := func(interval int) map[string]string {
		return map[string]string{"010-in.conf": fmt.Sprintf(fbIn, interval), "900-out.conf": fbOut}
	}

	// 1. A valid set for all three: each collector runs it.
	reloadsBefore := hotReloadCount(t, fbPort)
	q := apply(set(1, 1, fbFiles(2), map[string]string{"010-a.alloy": alloyV(`prometheus.scrape "s" { targets = prometheus.exporter.self.me.targets
 forward_to = [] }`)}, map[string]string{"010-base.yaml": otelBase(otPort), "020-extra.yaml": otelExtra("normal")}))
	for n, cs := range q.CollectorStatus {
		if cs.State != StateApplied || cs.Health != HealthHealthy {
			t.Fatalf("set 1: %s: %+v", n, cs)
		}
	}
	waitHTTP(t, "GET", fbHealth, 200)
	deadline := time.Now().Add(20 * time.Second)
	for hotReloadCount(t, fbPort) <= reloadsBefore {
		if time.Now().After(deadline) {
			t.Fatal("Fluent Bit did not reload")
		}
		time.Sleep(200 * time.Millisecond)
	}
	waitHTTP(t, "GET", alBase+"/-/healthy", 200)
	waitHTTP(t, "GET", otHealth, 200)
	good := q.Hash

	// 2. Fluent Bit gets a set that does not validate, Alloy one that applies
	// partly (a component that cannot be built), the Collector a valid one.
	// Only the Collector changes.
	reloadsBefore = hotReloadCount(t, fbPort)
	q = apply(set(2, 2,
		map[string]string{"010-in.conf": "[INPUT]\n    Name  nosuchplugin\n", "900-out.conf": fbOut},
		map[string]string{"010-a.alloy": alloyV("local.file \"missing\" {\n filename = \"/nonexistent/file\"\n}\n")},
		map[string]string{"010-base.yaml": otelBase(otPort), "020-extra.yaml": otelExtra("basic")}))
	if q.State != StateFailed {
		t.Fatalf("set 2: state %s", q.State)
	}
	fb, al, ot := q.CollectorStatus["fluent-bit"], q.CollectorStatus["alloy"], q.CollectorStatus["otel-collector"]
	if fb.State != StateFailed || !strings.HasPrefix(fb.Reason, "validate:") || fb.LastGoodHash != good || fb.Health != HealthHealthy {
		t.Fatalf("fluent-bit: %+v", fb)
	}
	if al.State != StateFailed || !strings.HasPrefix(al.Reason, "reload:") || al.LastGoodHash != good || al.Health != HealthHealthy {
		t.Fatalf("alloy (partial apply must fail and roll back): %+v", al)
	}
	if ot.State != StateApplied || ot.Health != HealthHealthy || ot.LastGoodHash == good {
		t.Fatalf("otel-collector was affected by the others: %+v", ot)
	}
	if got := readDir(t, fbDir)["010-in.conf"]; got != fmt.Sprintf(fbIn, 2) {
		t.Fatalf("Fluent Bit's last good set is not in place: %q", got)
	}
	if strings.Contains(readDir(t, alDir)["010-a.alloy"], "missing") {
		t.Fatal("Alloy's partial set was left in place")
	}
	if hotReloadCount(t, fbPort) != reloadsBefore {
		t.Fatal("Fluent Bit was reloaded for an invalid set")
	}
	waitHTTP(t, "GET", fbHealth, 200)
	waitHTTP(t, "GET", alBase+"/-/healthy", 200) // back on the last good set
	waitHTTP(t, "GET", otHealth, 200)

	// 3. The Collector gets an invalid set: the others, now valid, apply.
	q = apply(set(3, 3, fbFiles(3),
		map[string]string{"010-a.alloy": alloyV("")},
		map[string]string{"010-base.yaml": otelBase(otPort), "020-extra.yaml": "exporters: [nosuchexporter]\n"}))
	fb, al, ot = q.CollectorStatus["fluent-bit"], q.CollectorStatus["alloy"], q.CollectorStatus["otel-collector"]
	if fb.State != StateApplied || al.State != StateApplied || ot.State != StateFailed || !strings.HasPrefix(ot.Reason, "validate:") {
		t.Fatalf("set 3: %+v / %+v / %+v", fb, al, ot)
	}
	if got := readDir(t, otDir)["020-extra.yaml"]; got != otelExtra("basic") {
		t.Fatalf("Collector's last good set is not in place: %q", got)
	}
	waitHTTP(t, "GET", otHealth, 200)
}

func ptr[T any](v T) *T { return &v }
