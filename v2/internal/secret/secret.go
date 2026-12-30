// Package secret removes known secret values from text before it is logged,
// returned in an error or shown in a plan.
package secret

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// Mask replaces every secret.
const Mask = "***"

// Masker holds the secrets of one job. The zero value is ready and safe for
// concurrent use; a nil Masker masks everything.
type Masker struct {
	mu     sync.RWMutex
	values []string // longest first
}

// Add registers values, along with the forms they usually take when quoted or
// encoded. Each line of a multi-line value is registered too, so that output
// cut into lines is still masked.
func (m *Masker) Add(values ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	add := func(v string) {
		if strings.TrimSpace(v) != "" && !slices.Contains(m.values, v) {
			m.values = append(m.values, v)
		}
	}
	for _, v := range values {
		add(v)
		if strings.TrimSpace(v) == "" {
			continue
		}
		if j, err := json.Marshal(v); err == nil {
			add(string(j[1 : len(j)-1]))
		}
		add(base64.StdEncoding.EncodeToString([]byte(v)))
		add(url.QueryEscape(v))
		add(url.PathEscape(v))
		if strings.Contains(v, "\n") {
			for _, line := range strings.Split(v, "\n") {
				// Short lines such as "}" would mask unrelated text.
				if line = strings.TrimSpace(line); len(line) >= 8 {
					add(line)
				}
			}
		}
	}
	slices.SortStableFunc(m.values, func(a, b string) int { return len(b) - len(a) })
}

// String returns s with every secret replaced. Overlapping secrets are
// replaced as one span, so no part of either is left.
func (m *Masker) String(s string) string {
	if m == nil {
		return Mask
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var hide []bool
	for _, v := range m.values {
		for from := 0; ; {
			i := strings.Index(s[from:], v)
			if i < 0 {
				break
			}
			if hide == nil {
				hide = make([]bool, len(s))
			}
			for k := from + i; k < from+i+len(v); k++ {
				hide[k] = true
			}
			from += i + 1
		}
	}
	if hide == nil {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if !hide[i] {
			b.WriteByte(s[i])
		} else if i == 0 || !hide[i-1] {
			b.WriteString(Mask)
		}
	}
	return b.String()
}

// Error returns err with its text masked. The chain is dropped, so that
// unwrapping cannot bring a secret back.
func (m *Masker) Error(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(m.String(err.Error()))
}

// Output that is cut to a size limit is masked in two steps, so that a secret
// the cut went through does not survive as a part that no longer matches:
// TrimCut where the text was cut, then String over the whole, then any further
// shortening.

// Head is the first max bytes of s, without a part of a secret at the end.
func (m *Masker) Head(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return m.TrimCut(s[:max])
}

// TrimCut is for text whose end was cut off. If s ends in the beginning of a
// secret, that end is replaced by Mask, along with any whole secret that
// overlaps it. Other secrets are left for String.
func (m *Masker) TrimCut(s string) string {
	if m == nil {
		return Mask
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	cut := len(s)
	for _, v := range m.values {
		for p := max(0, len(s)-len(v)+1); p < cut; p++ {
			if strings.HasPrefix(v, s[p:]) {
				cut = p
				break
			}
		}
	}
	if cut == len(s) {
		return s
	}
	for moved := true; moved; {
		moved = false
		for _, v := range m.values {
			for q := max(0, cut-len(v)+1); q < cut; q++ {
				if strings.HasPrefix(s[q:], v) {
					cut, moved = q, true
					break
				}
			}
		}
	}
	return s[:cut] + Mask
}
