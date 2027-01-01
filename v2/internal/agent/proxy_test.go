//go:build !windows

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/settings"
)

func TestJobGetsOnlyTheConfiguredProxyAndItsPasswordIsMasked(t *testing.T) {
	f := newFixture(t)
	cred := filepath.Join(t.TempDir(), "cred")
	if err := os.WriteFile(cred, []byte("bob:hunter2pw"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.c.Proxy = &settings.Proxy{URL: "http://proxy.test:3128", NoProxy: "internal.test", CredentialsFile: cred}
	t.Setenv("HTTPS_PROXY", "http://from-the-agent-env.test")
	var env []string
	f.executorF = func(ctx context.Context, r actions.Request) (actions.Response, error) {
		env, _ = ctx.Value(extraEnvKey{}).([]string)
		// A job that echoes the variable must not leak the password.
		return actions.Response{Stdout: "HTTPS_PROXY=http://bob:hunter2pw@proxy.test:3128", Stderr: "pw hunter2pw"}, nil
	}
	data, err := f.run(f.record(t, echo))
	if err != nil {
		t.Fatal(err)
	}
	_, resp := f.open(t, data)
	if strings.Contains(resp.Stdout+resp.Stderr, "hunter2pw") {
		t.Fatalf("password in the result: %q %q", resp.Stdout, resp.Stderr)
	}
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "HTTPS_PROXY=http://bob:hunter2pw@proxy.test:3128") || strings.Contains(joined, "from-the-agent-env") {
		t.Fatalf("env: %v", env)
	}
	for _, e := range env {
		if !strings.Contains(strings.ToLower(e), "proxy") {
			t.Errorf("not a proxy variable: %q", e)
		}
	}
}

func TestNoProxySettingMeansNoProxyVariables(t *testing.T) {
	f := newFixture(t)
	var env []string
	f.executorF = func(ctx context.Context, r actions.Request) (actions.Response, error) {
		env, _ = ctx.Value(extraEnvKey{}).([]string)
		return actions.Response{}, nil
	}
	if _, err := f.run(f.record(t, echo)); err != nil {
		t.Fatal(err)
	}
	if len(env) != 0 {
		t.Fatalf("env: %v", env)
	}
}

func TestBadProxyCredentialsFailTheJobWithoutRunningIt(t *testing.T) {
	f := newFixture(t)
	f.c.Proxy = &settings.Proxy{URL: "http://proxy.test:3128", CredentialsFile: filepath.Join(t.TempDir(), "missing")}
	ran := false
	f.executorF = func(context.Context, actions.Request) (actions.Response, error) {
		ran = true
		return actions.Response{}, nil
	}
	data, err := f.run(f.record(t, echo))
	if err != nil {
		t.Fatal(err)
	}
	res, _ := f.open(t, data)
	if ran || res.Status != "failed" {
		t.Fatalf("ran %v status %s", ran, res.Status)
	}
}
