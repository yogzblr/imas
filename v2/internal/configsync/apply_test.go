package configsync

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/settings"
)

func setFiles(kv ...string) []SetFile {
	var out []SetFile
	for i := 0; i < len(kv); i += 2 {
		out = append(out, SetFile{Collector: "fluent-bit", Name: kv[i], Content: []byte(kv[i+1]), SHA256: ContentHash([]byte(kv[i+1]))})
	}
	return out
}

func readDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		m[e.Name()] = string(b)
	}
	return m
}

func noBegin() error { return nil }

func apply(t *testing.T, c settings.Collector, files []SetFile) CollectorState {
	t.Helper()
	return applyCollector(context.Background(), "fluent-bit", c, files, "H", noBegin)
}

func TestApplyFresh(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "conf.d")
	c := fakeCollector(dir)
	res := apply(t, c, setFiles("010-a.conf", "a\n", "020-b.conf", "b\n"))
	if res.State != StateApplied || res.Health != HealthHealthy || res.LastGoodHash != "H" {
		t.Fatalf("%+v", res)
	}
	if got := readDir(t, dir); len(got) != 2 || got["010-a.conf"] != "a\n" {
		t.Fatalf("dir: %v", got)
	}
	if reloads(t, dir) != 1 {
		t.Fatalf("reloads: %d", reloads(t, dir))
	}
	if _, err := os.Stat(stagingDir(dir)); err == nil {
		t.Fatal("staging directory left behind")
	}
}

// A collector is reloaded only when its files changed.
func TestApplyUnchangedNoReload(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "conf.d")
	c := fakeCollector(dir)
	files := setFiles("010-a.conf", "a\n")
	apply(t, c, files)
	res := apply(t, c, files)
	if res.State != StateApplied || reloads(t, dir) != 1 {
		t.Fatalf("%+v, reloads %d", res, reloads(t, dir))
	}
	apply(t, c, setFiles("010-a.conf", "changed\n"))
	if reloads(t, dir) != 2 {
		t.Fatalf("reloads %d, want 2", reloads(t, dir))
	}
}

func TestApplyRemovesDroppedFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "conf.d")
	c := fakeCollector(dir)
	apply(t, c, setFiles("010-a.conf", "a\n", "020-b.conf", "b\n"))
	apply(t, c, setFiles("020-b.conf", "b\n"))
	if got := readDir(t, dir); len(got) != 1 || got["020-b.conf"] == "" {
		t.Fatalf("%v", got)
	}
}

// An invalid set is never switched in; the last good one stays.
func TestApplyValidateFailureKeepsLastGood(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "conf.d")
	c := fakeCollector(dir)
	apply(t, c, setFiles("010-a.conf", "good\n"))
	res := apply(t, c, setFiles("010-a.conf", "BADSYNTAX\n"))
	if res.State != StateFailed || !strings.HasPrefix(res.Reason, "validate:") || !strings.Contains(res.Reason, "syntax error") {
		t.Fatalf("%+v", res)
	}
	if got := readDir(t, dir); got["010-a.conf"] != "good\n" {
		t.Fatalf("live set changed: %v", got)
	}
	if reloads(t, dir) != 1 {
		t.Fatal("a collector was reloaded for an invalid set")
	}
	if _, err := os.Stat(stagingDir(dir)); err == nil {
		t.Fatal("staging directory left behind")
	}
}

func TestApplyReloadFailureRollsBack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "conf.d")
	c := fakeCollector(dir)
	apply(t, c, setFiles("010-a.conf", "good\n"))
	res := apply(t, c, setFiles("010-a.conf", "FAILRELOAD\n"))
	if res.State != StateFailed || !strings.HasPrefix(res.Reason, "reload:") {
		t.Fatalf("%+v", res)
	}
	if got := readDir(t, dir); got["010-a.conf"] != "good\n" {
		t.Fatalf("not rolled back: %v", got)
	}
	if res.Health != HealthHealthy {
		t.Fatalf("health after rollback: %s", res.Health)
	}
}

func TestApplyHealthFailureRollsBack(t *testing.T) {
	healthPoll = 10 * time.Millisecond
	t.Cleanup(func() { healthPoll = time.Second })
	dir := filepath.Join(t.TempDir(), "conf.d")
	c := fakeCollector(dir)
	c.TimeoutSeconds = 3
	apply(t, c, setFiles("010-a.conf", "good\n"))
	res := apply(t, c, setFiles("010-a.conf", "UNHEALTHY\n"))
	if res.State != StateFailed || !strings.HasPrefix(res.Reason, "health:") {
		t.Fatalf("%+v", res)
	}
	if got := readDir(t, dir); got["010-a.conf"] != "good\n" {
		t.Fatalf("not rolled back: %v", got)
	}
}

// The first set has no last good one: a failure leaves no directory.
func TestApplyFirstSetFailureRemovesDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "conf.d")
	c := fakeCollector(dir)
	res := apply(t, c, setFiles("010-a.conf", "FAILRELOAD\n"))
	if res.State != StateFailed {
		t.Fatalf("%+v", res)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("a failed first set was left in place")
	}
}

func TestApplyEmptySetClearsDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "conf.d")
	c := fakeCollector(dir)
	apply(t, c, setFiles("010-a.conf", "a\n"))
	res := apply(t, c, nil)
	if res.State != StateApplied || len(readDir(t, dir)) != 0 {
		t.Fatalf("%+v %v", res, readDir(t, dir))
	}
}

func TestRecoverDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "conf.d")
	os.MkdirAll(lastGoodDir(dir), 0o755)
	os.WriteFile(filepath.Join(lastGoodDir(dir), "010-a.conf"), []byte("old"), 0o644)
	os.MkdirAll(stagingDir(dir), 0o755)
	restored, err := recoverDir(dir)
	if err != nil || !restored {
		t.Fatalf("%v %v", restored, err)
	}
	if got := readDir(t, dir); got["010-a.conf"] != "old" {
		t.Fatalf("%v", got)
	}
	if _, err := os.Stat(stagingDir(dir)); err == nil {
		t.Fatal("staging left")
	}
}

func TestExpand(t *testing.T) {
	got := expand(settings.Command{"x", "--config={file}", "--dir={dir}", "-v"}, "/d", []string{"/d/a", "/d/b"})
	want := []string{"x", "--config=/d/a", "--config=/d/b", "--dir=/d", "-v"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("%v", got)
	}
}

func TestStepNotRunning(t *testing.T) {
	_, err := runStep(context.Background(), settings.Step{Command: settings.Command{"/nonexistent/collector"}}, "", "", nil, time.Second)
	if healthOf(err) != HealthStopped {
		t.Fatalf("health %s for %v", healthOf(err), err)
	}
}

func TestDetail(t *testing.T) {
	if got := detail("a\x00b\n\n c\t\x1b[31m"); got != "a b c [31m" {
		t.Fatalf("%q", got)
	}
	if len(detail(strings.Repeat("é", 1000))) > maxDetail+3 {
		t.Fatal("not cut")
	}
}

// "{main}" includes every file of the set, so an error in any one of them is
// found, and the generated file does not stay behind.
func TestValidateMain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "conf.d")
	c := fakeCollector(dir)
	exe, _ := os.Executable()
	c.Validate = settings.Step{Command: settings.Command{exe, "helper", "validate-main", "{main}"}}
	if res := apply(t, c, setFiles("010-a.conf", "fine\n", "020-b.conf", "fine\n")); res.State != StateApplied {
		t.Fatalf("%+v", res)
	}
	res := apply(t, c, setFiles("010-a.conf", "fine\n", "020-b.conf", "BADSYNTAX\n"))
	if res.State != StateFailed || !strings.Contains(res.Reason, "020-b.conf") {
		t.Fatalf("an error in the second file was not found: %+v", res)
	}
	if _, err := os.Stat(stagingDir(dir) + ".main"); err == nil {
		t.Fatal("the generated main file was left behind")
	}
}
