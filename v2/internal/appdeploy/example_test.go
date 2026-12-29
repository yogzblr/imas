package appdeploy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// The example in examples/C must work as shipped, on every system.
func TestExampleWebapp(t *testing.T) {
	example := filepath.Join("..", "..", "examples", "C", "webapp")
	dest := filepath.Join(t.TempDir(), "out")
	opts := func(mode string, secrets map[string]string) Options {
		mask := &secret.Masker{}
		return Options{
			Mode: mode, Workflow: "install", Mask: mask, WorkDir: t.TempDir(), Secrets: secrets,
			Allowed: []string{"file", "template", "config-patch", "shell"},
			Params:  map[string]any{"dest": dest, "port": int64(9090), "hosts": []any{"alpha", "beta", "gamma"}},
			Log:     joblog.New(os.Stderr, "job-12345678", 1, mask),
			Environ: minimalEnv(t.TempDir()),
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	if _, err := Execute(ctx, example, opts("plan", nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dest); err == nil {
		t.Fatal("plan mode created the directory")
	}

	rep, err := Execute(ctx, example, opts("run", map[string]string{"api_token": "fake-example-value"}))
	if err != nil {
		t.Fatalf("%v\n%+v", err, rep)
	}
	conf, err := os.ReadFile(filepath.Join(dest, "app.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# hello", "listen = 9090", "upstream = alpha", "upstream = gamma", "token = fake-example-value"} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("app.conf lacks %q:\n%s", want, conf)
		}
	}
	settings, _ := os.ReadFile(filepath.Join(dest, "settings.yaml"))
	for _, want := range []string{"# Settings. Comments and key order survive config-patch.", "port: 9090", "- alpha", "name: web"} {
		if !strings.Contains(string(settings), want) {
			t.Errorf("settings.yaml lacks %q:\n%s", want, settings)
		}
	}
	if got := rep.Outputs["shown"]; !strings.Contains(got.(string), "configured for 3 hosts") {
		t.Errorf("shown = %q", got)
	}
	if strings.Contains(string(mustJSON(t, rep)), "fake-example-value") {
		t.Error("the secret is in the report")
	}
}

func mustJSON(t *testing.T, r *Report) []byte {
	t.Helper()
	b, _, err := r.Marshal(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
