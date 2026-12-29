package e2e

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// buildVersioned builds the agent with a version, as a release would.
func buildVersioned(t *testing.T, version string) string {
	t.Helper()
	out := Exe(filepath.Join(t.TempDir(), "agent"))
	ld := "-X github.com/yogzblr/imas/v2/internal/version.Version=" + version
	if msg, err := exec.Command("go", "build", "-ldflags", ld, "-o", out, "../cmd/agent").CombinedOutput(); err != nil {
		t.Fatalf("build agent %s: %v: %s", version, err, msg)
	}
	return out
}

func copyExe(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// Check 9, the part that needs no service: a bad signature, bad hash, unknown
// key, wrong ring or tenant, downgrade and failing self-test change nothing.
// These run the real updater and jobctl on both platforms; no job runs. A
// good update needs the service controller (stream A) and is stream I's.
func TestCheck9BadUpdatesChangeNothing(t *testing.T) {
	e := New(t)
	installed := e.Path("bin/" + Exe("agent"))
	copyExe(t, buildVersioned(t, "1.0.0"), installed)
	before, err := os.ReadFile(installed)
	if err != nil {
		t.Fatal(err)
	}
	newAgent := buildVersioned(t, "1.1.0")
	repo := e.Path("repo")
	backend := e.Path("backend.json")

	apply := func(update string) string {
		t.Helper()
		_, errOut, err := e.Run(e.Update, "apply", "-config", e.Path("updater.json"), "-update", update, "-lock-timeout", "5s")
		if err == nil {
			t.Fatalf("%s: the updater accepted it", update)
		}
		return errOut
	}
	check := func(what string) {
		t.Helper()
		now, err := os.ReadFile(installed)
		if err != nil || string(now) != string(before) {
			t.Fatalf("%s: the agent changed", what)
		}
		if _, err := os.Stat(e.Path("updater-state/journal.json")); err == nil {
			t.Fatalf("%s: a journal exists, so the service was touched", what)
		}
	}
	mk := func(name string, args ...string) string {
		out := e.Path(name + ".json")
		e.MustRun(e.Ctl, append([]string{"update", "-backend", backend, "-binary", newAgent, "-repo", repo, "-out", out}, args...)...)
		return out
	}

	for _, fault := range []string{"bad-signature", "bad-hash", "unknown-key", "wrong-ring", "wrong-tenant"} {
		apply(mk(fault, "-version", "1.1.0", "-fault", fault))
		check(fault)
	}
	apply(mk("downgrade", "-version", "0.0.0-0"))
	check("downgrade")
	apply(mk("min", "-version", "1.1.0", "-min-version", "1.0.1"))
	check("min-version")

	// A binary whose selftest fails: the jobctl binary is no agent.
	e.MustRun(e.Ctl, "update", "-backend", backend, "-binary", e.Ctl, "-repo", repo, "-version", "1.2.0", "-out", e.Path("bad-binary.json"))
	apply(e.Path("bad-binary.json"))
	check("failing self-test")

	// The positive control: a good update gets as far as the service, which
	// is not built yet, and stops there with nothing changed.
	good := mk("good", "-version", "1.1.0")
	msg := apply(good)
	// Windows cannot run the agent's child until stream A (step 2), so there
	// the real agent's selftest fails first. Stream I removes this exception.
	if runtime.GOOS == "windows" && strings.Contains(msg, "selftest failed") {
		check("good update, Windows selftest")
		return
	}
	if !strings.Contains(msg, "service") {
		t.Fatalf("a good update should stop at the service: %s", msg)
	}
	check("good update before the service exists")
}
