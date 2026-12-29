package configsync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"time"
	"unicode"

	"github.com/yogzblr/imas/v2/internal/settings"
)

const (
	defaultStepTimeout = 30 * time.Second
	maxDetail          = 400
)

// healthPoll is how often a health step is repeated while a collector comes
// up after a reload. Tests shorten it.
var healthPoll = time.Second

// expand returns the arguments of a command for a set in dir: "{dir}" is
// replaced everywhere, and an argument with "{file}" is repeated per file.
func expand(cmd settings.Command, dir string, files []string) []string {
	var out []string
	for _, a := range cmd {
		a = strings.ReplaceAll(a, "{dir}", dir)
		if !strings.Contains(a, "{file}") {
			out = append(out, a)
			continue
		}
		for _, f := range files {
			out = append(out, strings.ReplaceAll(a, "{file}", f))
		}
	}
	return out
}

// errNotRunning marks a step that failed because nothing answered or the
// program could not be started: the collector is stopped, not unhealthy.
var errNotRunning = errors.New("not running")

// runStep runs one command or HTTP request, bounded by timeout. The returned
// text is a short, printable piece of the output for the failure reason.
func runStep(ctx context.Context, s settings.Step, defMethod, dir string, files []string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if len(s.Command) > 0 {
		args := expand(s.Command, dir, files)
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		cmd.WaitDelay = 2 * time.Second
		err := cmd.Run()
		if err == nil {
			return detail(out.String()), nil
		}
		var ee *exec.ExitError
		if ctx.Err() != nil {
			return detail(out.String()), fmt.Errorf("timed out after %s", timeout)
		}
		if !errors.As(err, &ee) {
			return "", fmt.Errorf("%w: %v", errNotRunning, err)
		}
		return detail(out.String()), fmt.Errorf("%s", ee)
	}
	method := s.Method
	if method == "" {
		method = defMethod
	}
	req, err := http.NewRequestWithContext(ctx, method, s.URL, nil)
	if err != nil {
		return "", err
	}
	// No redirects: a collector's control endpoint answers directly.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		var ne *net.OpError
		if errors.As(err, &ne) && ne.Op == "dial" {
			return "", fmt.Errorf("%w: %v", errNotRunning, err)
		}
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return detail(string(body)), fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return detail(string(body)), nil
}

// detail makes output fit in a reason: printable, one line, short.
func detail(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxDetail {
		s = s[:maxDetail]
		for len(s) > 0 && s[len(s)-1] >= 0x80 { // do not cut a UTF-8 sequence
			s = s[:len(s)-1]
		}
		s += "..."
	}
	return s
}

func stepTimeout(c settings.Collector) time.Duration {
	if c.TimeoutSeconds > 0 {
		return time.Duration(c.TimeoutSeconds) * time.Second
	}
	return defaultStepTimeout
}

func validStep(s settings.Step) bool {
	return (len(s.Command) > 0) != (s.URL != "")
}
