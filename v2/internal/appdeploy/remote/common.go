package remote

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// maxOutput bounds what is kept of a command's stdout or stderr.
const maxOutput = 1 << 20

// capBuffer keeps the first maxOutput bytes and drops the rest.
type capBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	cut bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := maxOutput - c.buf.Len(); len(p) > room {
		c.buf.Write(p[:max(room, 0)])
		c.cut = true
	} else {
		c.buf.Write(p)
	}
	return len(p), nil
}

// text is what was kept, without a part of a secret where it was cut.
func (c *capBuffer) text(mask *secret.Masker) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cut {
		return mask.TrimCut(c.buf.String())
	}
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

// fail builds "appdeploy: <action>: <detail>" with secrets masked.
func fail(env registry.Env, action string, detail any) error {
	return errors.New(env.Mask.String("appdeploy: " + action + ": " + fmt.Sprint(detail)))
}

// rel resolves a path from a workflow against the manifest directory.
func rel(base, p string) string {
	if filepath.IsAbs(p) || base == "" {
		return p
	}
	return filepath.Join(base, p)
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
