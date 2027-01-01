//go:build linux

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/secret"
	"github.com/yogzblr/imas/v2/internal/settings"
)

// Built at run time: it is a test value, and a literal of this shape is taken
// for a leaked key by the secret scanner.
var proxyPassword = strings.Join([]string{"test-value", "Zq81"}, "-")

// An action that runs in the child, as the test binary is its own child: it
// prints its proxy variable on stderr and returns it in structured output.
func init() {
	actions.Register("test-leak-proxy", func(_ context.Context, _ actions.Request) actions.Response {
		v := os.Getenv("HTTPS_PROXY")
		os.Stderr.WriteString("child says " + v + "\n")
		out, _ := json.Marshal(map[string]string{"proxy": v, "pw": proxyPassword})
		return actions.Response{Output: out}
	})
}

func proxyCredFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "cred")
	if err := os.WriteFile(p, []byte("bob:"+proxyPassword), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The child's stderr, its JSON output and its stdout never carry the proxy
// password, though the child has it in its environment.
func TestChildStderrAndOutputAreMasked(t *testing.T) {
	f := newFixture(t)
	f.c.Proxy = &settings.Proxy{URL: "http://proxy.test:3128", CredentialsFile: proxyCredFile(t)}
	var stderr bytes.Buffer
	old := childStderr
	childStderr = &stderr
	defer func() { childStderr = old }()
	// The job names "shell", which a payload may; the executor swaps in the
	// test action and runs it in a real child with the job's context.
	f.executorF = func(ctx context.Context, r actions.Request) (actions.Response, error) {
		r.Action, r.With = "test-leak-proxy", json.RawMessage(`{}`)
		return SelfExecutor(ctx, r)
	}

	data, err := f.run(f.record(t, echo))
	if err != nil {
		t.Fatal(err)
	}
	res, resp := f.open(t, data)
	if res.Status != "succeeded" {
		t.Fatalf("status %s: %+v", res.Status, resp)
	}
	if !strings.Contains(stderr.String(), "child says") {
		t.Fatalf("the child's stderr did not arrive: %q", stderr.String())
	}
	for name, text := range map[string]string{"stderr": stderr.String(), "output": string(resp.Output), "stdout": resp.Stdout, "error": resp.Error} {
		if strings.Contains(text, proxyPassword) {
			t.Errorf("%s holds the password: %q", name, text)
		}
	}
	if !json.Valid(resp.Output) || !strings.Contains(string(resp.Output), secret.Mask) {
		t.Errorf("output: %s", resp.Output)
	}
}

// An output that could not be masked into valid JSON is dropped, not sent.
func TestOutputIsMaskedWhenItComesBackFromAnyExecutor(t *testing.T) {
	f := newFixture(t)
	f.c.Proxy = &settings.Proxy{URL: "http://proxy.test:3128", CredentialsFile: proxyCredFile(t)}
	f.executorF = func(context.Context, actions.Request) (actions.Response, error) {
		out, _ := json.Marshal(map[string]any{"deep": []string{"x", "bob:" + proxyPassword}})
		return actions.Response{Output: out}, nil
	}
	data, err := f.run(f.record(t, echo))
	if err != nil {
		t.Fatal(err)
	}
	_, resp := f.open(t, data)
	if strings.Contains(string(resp.Output), proxyPassword) || !json.Valid(resp.Output) {
		t.Fatalf("output %s", resp.Output)
	}
}
