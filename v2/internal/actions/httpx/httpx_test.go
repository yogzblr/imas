package httpx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
)

func do(t *testing.T, a Args) (Result, error) {
	t.Helper()
	return Run(context.Background(), a)
}

func TestGetExtractAndExpectations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"a":{"b":[1,"two"]},"ok":true}`)
	}))
	defer srv.Close()
	res, err := do(t, Args{URL: srv.URL, ExpectStatus: []int{200}, BodyContains: `"ok"`,
		Extract: map[string]string{"first": "a.b.0", "second": "a.b.1", "ok": "ok"}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"first": "1", "second": "two", "ok": "true"}
	for k, v := range want {
		if res.Extracted[k] != v {
			t.Errorf("extracted[%s] = %q, want %q", k, res.Extracted[k], v)
		}
	}
	if res.Status != 200 || !strings.Contains(res.Body, `"two"`) {
		t.Errorf("bad result %+v", res)
	}
}

func TestFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/boom" {
			w.WriteHeader(500)
		}
		io.WriteString(w, "plain text")
	}))
	defer srv.Close()
	cases := []struct {
		name string
		a    Args
		want string
	}{
		{"default needs 2xx", Args{URL: srv.URL + "/boom"}, "not 2xx"},
		{"status list", Args{URL: srv.URL, ExpectStatus: []int{204}}, "not an expected status"},
		{"contains", Args{URL: srv.URL, BodyContains: "absent"}, "does not contain"},
		{"extract not json", Args{URL: srv.URL, Extract: map[string]string{"x": "a"}}, "not valid JSON"},
		{"bad url", Args{URL: "ftp://x"}, "invalid URL"},
		{"bad ca", Args{URL: srv.URL, CAPEM: "nope"}, "ca_pem"},
	}
	for _, c := range cases {
		res, err := do(t, c.a)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
		if c.name == "default needs 2xx" && res.Status != 500 {
			t.Errorf("result not returned with the failure: %+v", res)
		}
	}
	_, err := do(t, Args{URL: srv.URL, Extract: map[string]string{"x": "a"}, BodyContains: "plain"})
	if err == nil {
		t.Error("extract on text must fail")
	}
}

func TestMethodHeadersBody(t *testing.T) {
	var got struct {
		method, header, body string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.method, got.header, got.body = r.Method, r.Header.Get("X-Token"), string(b)
	}))
	defer srv.Close()
	if _, err := do(t, Args{URL: srv.URL, Method: "POST", Headers: map[string]string{"X-Token": "abc"}, Body: "payload"}); err != nil {
		t.Fatal(err)
	}
	if got.method != "POST" || got.header != "abc" || got.body != "payload" {
		t.Errorf("server saw %+v", got)
	}
}

func TestBodyCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Repeat("x", MaxBody+500))
	}))
	defer srv.Close()
	res, err := do(t, Args{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Body) != MaxBody || !res.Truncated {
		t.Errorf("len %d truncated %v", len(res.Body), res.Truncated)
	}
}

func TestTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	_, err := do(t, Args{URL: srv.URL, TimeoutSeconds: 1})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, Args{URL: srv.URL}); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Errorf("err = %v", err)
	}
}

func TestTLSVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "secure")
	}))
	defer srv.Close()
	// The system roots do not trust the test certificate, and no option
	// skips the check.
	_, err := do(t, Args{URL: srv.URL})
	if err == nil || !strings.Contains(err.Error(), "unknown authority") {
		t.Fatalf("err = %v", err)
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	res, err := do(t, Args{URL: srv.URL, CAPEM: ca})
	if err != nil || res.Body != "secure" {
		t.Fatalf("with the CA: %v %+v", err, res)
	}
	// A CA replaces the system roots: a server it does not sign fails.
	ca2 := unrelatedCA(t)
	if _, err := do(t, Args{URL: srv.URL, CAPEM: ca2}); err == nil {
		t.Error("a different CA must not trust the server")
	}
	// The struct has no field that could turn verification off.
	var a Args
	if err := actions.Decode([]byte(`{"url":"https://x","insecure":true}`), &a); err == nil {
		t.Error("an insecure option was accepted")
	}
}

func unrelatedCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Redirects: credentials stay with the host they were meant for.
func TestRedirectDoesNotForwardCredentials(t *testing.T) {
	var mu sync.Mutex
	var seen http.Header
	var seenBody string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = r.Header.Clone()
		b, _ := io.ReadAll(r.Body)
		seenBody = string(b)
	}))
	defer target.Close()
	// 127.0.0.1 and localhost are different hosts.
	other := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	var kind int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			w.Header().Set("Location", "/final")
			w.WriteHeader(302)
		case "/final":
			mu.Lock()
			seen = r.Header.Clone()
			mu.Unlock()
		default:
			w.Header().Set("Location", other)
			w.WriteHeader(kind)
		}
	}))
	defer origin.Close()
	h := map[string]string{"Authorization": "Bearer s3cret", "X-Api-Key": "k3y", "Cookie": "c=1"}

	kind = 302
	if _, err := do(t, Args{URL: origin.URL + "/x", Headers: h}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	for k := range h {
		if seen.Get(k) != "" {
			t.Errorf("%s was forwarded to another host", k)
		}
	}
	mu.Unlock()

	// Same host: headers stay.
	if _, err := do(t, Args{URL: origin.URL + "/same", Headers: h}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if seen.Get("X-Api-Key") != "k3y" {
		t.Error("headers were dropped on a same-host redirect")
	}
	mu.Unlock()

	// 307 would repeat the body at another host: refused.
	kind = 307
	_, err := do(t, Args{URL: origin.URL + "/x", Method: "POST", Body: "topsecret", Headers: h})
	if err == nil || !strings.Contains(err.Error(), "redirect refused") {
		t.Errorf("err = %v", err)
	}
	mu.Lock()
	if seenBody != "" {
		t.Error("body reached another host")
	}
	mu.Unlock()
}

func TestRedirectLoopAndDowngrade(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/again", 302)
	}))
	defer srv.Close()
	if _, err := do(t, Args{URL: srv.URL}); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("err = %v", err)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, 302)
	}))
	defer tlsSrv.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw}))
	if _, err := do(t, Args{URL: tlsSrv.URL, CAPEM: ca}); err == nil || !strings.Contains(err.Error(), "https to http") {
		t.Errorf("err = %v", err)
	}
}

// Errors must not echo user info, headers, or bodies.
func TestErrorsDoNotEchoSecrets(t *testing.T) {
	secrets := []string{"hunter2", "tok3n-value", "body-secret"}
	_, err := do(t, Args{
		URL:     "http://user:hunter2@127.0.0.1:1/path?key=hunter2",
		Headers: map[string]string{"Authorization": "tok3n-value"},
		Body:    "body-secret", Method: "POST", TimeoutSeconds: 2,
	})
	if err == nil {
		t.Fatal("expected a connection error")
	}
	for _, s := range secrets {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error echoes %q: %v", s, err)
		}
	}
	_, err = do(t, Args{URL: "http://user:hunter2@bad host/"})
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("bad URL error: %v", err)
	}
	// A failed body expectation does not echo the body either.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "body-secret") }))
	defer srv.Close()
	_, err = do(t, Args{URL: srv.URL, BodyContains: "missing"})
	if err == nil || strings.Contains(err.Error(), "body-secret") {
		t.Errorf("expectation error: %v", err)
	}
}

func TestActionResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		io.WriteString(w, "down")
	}))
	defer srv.Close()
	with, _ := json.Marshal(map[string]any{"url": srv.URL, "expect_status": []int{200}})
	resp := actions.Run(context.Background(), actions.Request{Action: "http", With: with})
	if resp.ExitCode == 0 || resp.Error == "" || len(resp.Output) == 0 {
		t.Errorf("a failed expectation must fail the action and keep the output: %+v", resp)
	}
	with, _ = json.Marshal(map[string]any{"url": srv.URL, "expect_status": []int{503}})
	resp = actions.Run(context.Background(), actions.Request{Action: "http", With: with})
	if resp.ExitCode != 0 || resp.Error != "" {
		t.Errorf("unexpected failure: %+v", resp)
	}
	resp = actions.Run(context.Background(), actions.Request{Action: "http", With: []byte(`{"url":"x","bogus":1}`)})
	if resp.ExitCode == 0 {
		t.Error("unknown field accepted")
	}
}
