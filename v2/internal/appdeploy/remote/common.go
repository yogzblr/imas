package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// maxOutput bounds what is kept of one command's stdout or stderr.
const maxOutput = 1 << 20

// hostList is "hosts": a list, or one comma separated string.
type hostList []string

func (h *hostList) UnmarshalJSON(data []byte) error {
	var one string
	if json.Unmarshal(data, &one) == nil {
		*h = splitList(one)
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return errors.New("hosts must be a list or a comma separated string")
	}
	*h = nil
	for _, m := range many {
		*h = append(*h, splitList(m)...)
	}
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// duration is a Go duration string such as "60s", or a number of seconds.
type duration time.Duration

func (d *duration) UnmarshalJSON(data []byte) error {
	var s string
	if json.Unmarshal(data, &s) == nil {
		v, err := time.ParseDuration(strings.TrimSpace(s))
		if err != nil || v < 0 {
			return errors.New("a duration is wrong")
		}
		*d = duration(v)
		return nil
	}
	var n float64
	if json.Unmarshal(data, &n) != nil || n < 0 {
		return errors.New("a duration is wrong")
	}
	*d = duration(time.Duration(n * float64(time.Second)))
	return nil
}

func (d duration) or(def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return time.Duration(d)
}

// hostResult is what one host produced.
type hostResult struct {
	Host     string
	Stdout   string
	ExitCode int
}

// capBuffer keeps the first maxOutput bytes and drops the rest.
type capBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *capBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := maxOutput - c.buf.Len(); len(p) > room {
		c.buf.Write(p[:max(room, 0)])
	} else {
		c.buf.Write(p)
	}
	return len(p), nil
}

func (c *capBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

// tail returns the end of s, for an error message.
func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = "..." + s[len(s)-n:]
	}
	return s
}

// isTemplate reports whether a value still holds an unrendered template. Check
// runs before rendering and must not judge such a value.
func isTemplate(s string) bool { return strings.Contains(s, "{{") || strings.Contains(s, "{%") }

// forEachHosts runs fn on every host. In parallel every host is tried and all
// failures are reported; in sequence the first failure stops the rest. Results
// come back in host order, for the hosts that ran.
func forEachHosts(ctx context.Context, hosts []string, parallel bool, fn func(context.Context, string) (hostResult, error)) ([]hostResult, error) {
	results := make([]hostResult, len(hosts))
	ran := make([]bool, len(hosts))
	errs := make([]error, len(hosts))
	if parallel && len(hosts) > 1 {
		var g errgroup.Group
		for i, h := range hosts {
			g.Go(func() error {
				results[i], errs[i] = fn(ctx, h)
				ran[i] = true
				return nil
			})
		}
		_ = g.Wait()
	} else {
		for i, h := range hosts {
			if ctx.Err() != nil {
				errs[i] = ctx.Err()
				break
			}
			results[i], errs[i] = fn(ctx, h)
			ran[i] = true
			if errs[i] != nil {
				break
			}
		}
	}
	var out []hostResult
	var failed []error
	for i := range hosts {
		if ran[i] {
			out = append(out, results[i])
		}
		if errs[i] != nil {
			failed = append(failed, errs[i])
		}
	}
	return out, errors.Join(failed...)
}

// output is the step's stdout: the host's own text for one host, and for
// several a JSON object of host to text.
func output(rs []hostResult) registry.Output {
	if len(rs) == 1 {
		return registry.Output{Stdout: rs[0].Stdout}
	}
	m := map[string]string{}
	for _, r := range rs {
		m[r.Host] = r.Stdout
	}
	b, _ := json.Marshal(m)
	return registry.Output{Stdout: string(b)}
}

// fail builds "appdeploy: <action>: <host>: <detail>" with secrets masked.
func fail(env registry.Env, action, host string, detail any) error {
	msg := fmt.Sprint(detail)
	if host != "" {
		msg = host + ": " + msg
	}
	return errors.New(env.Mask.String("appdeploy: " + action + ": " + msg))
}

// addSecrets registers credentials with the job's masker.
func addSecrets(m *secret.Masker, v ...string) {
	if m != nil {
		m.Add(v...)
	}
}

// requireKeys reports a missing required field in a "with" block that may hold
// unrendered templates.
func requireKeys(with map[string]any, keys ...string) error {
	for _, k := range keys {
		if v, ok := with[k]; !ok || v == nil || v == "" {
			return fmt.Errorf("missing field %q", k)
		}
	}
	return nil
}
