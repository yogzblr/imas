// Package httpx is the "http" action, also used by appdeploy.
//
// It uses only the standard library, and the one JSON dependency, gjson, for
// value extraction. There is no option to skip TLS verification, and no
// credential is forwarded to another host on a redirect.
package httpx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/tidwall/gjson"

	"github.com/yogzblr/imas/v2/internal/actions"
)

// Limits. MaxBody is the response cap of BUILD.md step 5.
const (
	MaxBody        = 1 << 20
	DefaultTimeout = 30 * time.Second
	maxRedirects   = 10
)

// Args matches schemas/action-http.json. There is deliberately no option to
// skip TLS verification.
type Args struct {
	Method         string            `json:"method,omitempty"`
	URL            string            `json:"url"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           string            `json:"body,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	// CAPEM, if set, is trusted instead of the system roots.
	CAPEM        string `json:"ca_pem,omitempty"`
	ExpectStatus []int  `json:"expect_status,omitempty"`
	BodyContains string `json:"body_contains,omitempty"`
	// Extract maps a name to a gjson path in the response body.
	Extract map[string]string `json:"extract,omitempty"`
}

type Result struct {
	Status     int               `json:"status"`
	Body       string            `json:"body"`
	Truncated  bool              `json:"truncated,omitempty"`
	Extracted  map[string]string `json:"extracted,omitempty"`
	DurationMS int64             `json:"duration_ms"`
}

// Run makes the request. A failed expectation is an error, returned together
// with the result. Errors must not echo headers, bodies or the URL's user info:
// they name the failing step and, where it helps, a header or value name.
func Run(ctx context.Context, a Args) (Result, error) {
	start := time.Now()
	res, err := run(ctx, a)
	res.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		return res, fmt.Errorf("http: %w", err)
	}
	return res, nil
}

func run(ctx context.Context, a Args) (Result, error) {
	var res Result
	method := a.Method
	if method == "" {
		method = http.MethodGet
	}
	u, err := url.Parse(a.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		// url.Error would echo the URL, which may carry credentials.
		return res, errors.New("invalid URL")
	}
	timeout := DefaultTimeout
	if a.TimeoutSeconds > 0 {
		timeout = time.Duration(a.TimeoutSeconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client, err := newClient(a)
	if err != nil {
		return res, err
	}
	var body io.Reader
	if a.Body != "" {
		body = strings.NewReader(a.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.URL, body)
	if err != nil {
		return res, errors.New("invalid request")
	}
	for k, v := range a.Headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return res, transportError(ctx, err)
	}
	defer resp.Body.Close()
	res.Status = resp.StatusCode

	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return res, transportError(ctx, err)
	}
	if len(data) > MaxBody {
		data, res.Truncated = data[:MaxBody], true
	}
	res.Body = string(data)

	expect := a.ExpectStatus
	if len(expect) == 0 {
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return res, fmt.Errorf("status %d is not 2xx", resp.StatusCode)
		}
	} else if !slices.Contains(expect, resp.StatusCode) {
		return res, fmt.Errorf("status %d is not an expected status", resp.StatusCode)
	}
	if a.BodyContains != "" && !strings.Contains(res.Body, a.BodyContains) {
		return res, errors.New("response body does not contain the expected text")
	}
	if len(a.Extract) > 0 {
		if res.Extracted, err = extract(data, a.Extract); err != nil {
			return res, err
		}
	}
	return res, nil
}

func extract(body []byte, paths map[string]string) (map[string]string, error) {
	if !gjson.ValidBytes(body) {
		return nil, errors.New("extract: response body is not valid JSON")
	}
	names := make([]string, 0, len(paths))
	for n := range paths {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make(map[string]string, len(paths))
	for _, n := range names {
		v := gjson.GetBytes(body, paths[n])
		if !v.Exists() {
			return nil, fmt.Errorf("extract: nothing found for %q", n)
		}
		out[n] = v.String()
	}
	return out, nil
}

// transportError reports a failed round trip without the URL or any header.
func transportError(ctx context.Context, err error) error {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return errors.New("timed out")
	case errors.Is(ctx.Err(), context.Canceled):
		return errors.New("cancelled")
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ref *redirectError
	if errors.As(err, &ref) {
		return ref
	}
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &unknown):
		return errors.New("tls: certificate signed by an unknown authority")
	case errors.As(err, &host):
		return errors.New("tls: certificate is not valid for the host")
	case errors.As(err, &invalid):
		return errors.New("tls: certificate is not valid")
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return fmt.Errorf("network: %s failed", op.Op)
	}
	return errors.New("request failed")
}

type redirectError struct{ msg string }

func (e *redirectError) Error() string { return "redirect refused: " + e.msg }

func newClient(a Args) (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if a.CAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(a.CAPEM)) {
			return nil, errors.New("ca_pem holds no certificate")
		}
		tc.RootCAs = pool
	}
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     tc,
		TLSHandshakeTimeout: 15 * time.Second,
		DialContext:         (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   true,
	}
	origin := hostPort(a.URL)
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return &redirectError{"too many redirects"}
			}
			prev := via[len(via)-1]
			if prev.URL.Scheme == "https" && req.URL.Scheme != "https" {
				return &redirectError{"https to http"}
			}
			if hostPort(req.URL.String()) != origin {
				// Nothing the job set goes to another host: not its
				// headers (Go drops only the well-known ones) and not its
				// body, which 307 and 308 would repeat.
				if req.GetBody != nil {
					return &redirectError{"body would go to another host"}
				}
				for k := range a.Headers {
					req.Header.Del(k)
				}
				req.Header.Del("Authorization")
				req.Header.Del("Cookie")
				req.Header.Del("Proxy-Authorization")
				req.Host = ""
			}
			return nil
		},
	}, nil
}

// hostPort is the origin's host and port, lower case, with the default port
// filled in so that "a:443" and "a" compare equal.
func hostPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}

func init() { actions.Register("http", action) }

func action(ctx context.Context, req actions.Request) actions.Response {
	var a Args
	if err := actions.Decode(req.With, &a); err != nil {
		return actions.Fail(fmt.Errorf("http: %w", err))
	}
	res, err := Run(ctx, a)
	out, merr := json.Marshal(res)
	if merr != nil {
		return actions.Fail(merr)
	}
	if err != nil {
		r := actions.Fail(err)
		// A failed expectation still has a response worth reading.
		if res.Status != 0 {
			r.Output = out
		}
		return r
	}
	return actions.Response{Output: out}
}
