package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/agent"
	"github.com/yogzblr/imas/v2/internal/canon"
	"github.com/yogzblr/imas/v2/internal/envelope"
	hubschema "github.com/yogzblr/imas/v2/schemas/hub"
)

type hubEnv struct {
	t                       *testing.T
	dir                     string
	agent, enrol, adminAddr string
	cancel                  context.CancelFunc
	done                    chan error
	ca                      *x509.CertPool
}

// startHub runs serve-hub in this process on free ports.
func startHub(t *testing.T, extra ...string) *hubEnv {
	t.Helper()
	dir := t.TempDir()
	must(t, "init", "-dir", dir)
	ready := filepath.Join(dir, "ready.json")
	args := append([]string{"-backend", filepath.Join(dir, "backend.json"), "-ready-file", ready}, extra...)
	ctx, cancel := context.WithCancel(context.Background())
	e := &hubEnv{t: t, dir: dir, cancel: cancel, done: make(chan error, 1)}
	go func() { e.done <- serveHub(ctx, args, io.Discard) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-e.done:
		case <-time.After(10 * time.Second):
			t.Error("hub did not stop")
		}
	})
	var addrs map[string]string
	for i := 0; i < 300; i++ {
		if data, err := os.ReadFile(ready); err == nil && json.Unmarshal(data, &addrs) == nil {
			break
		}
		select {
		case err := <-e.done:
			t.Fatalf("hub stopped: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if addrs == nil {
		t.Fatal("hub not ready")
	}
	e.agent, e.enrol, e.adminAddr = addrs["agent"], addrs["enrol"], addrs["admin"]
	e.ca = x509.NewCertPool()
	ca, _ := os.ReadFile(filepath.Join(dir, "ca.crt"))
	e.ca.AppendCertsFromPEM(ca)
	return e
}

func (e *hubEnv) client(cert *tls.Certificate) *http.Client {
	cfg := &tls.Config{RootCAs: e.ca, MinVersion: tls.VersionTLS12}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 20 * time.Second}
}

// initCert is the certificate that 'jobctl init' wrote.
func (e *hubEnv) initCert() *tls.Certificate {
	c, err := tls.LoadX509KeyPair(filepath.Join(e.dir, "agent.crt"), filepath.Join(e.dir, "agent.key"))
	if err != nil {
		e.t.Fatal(err)
	}
	return &c
}

func (e *hubEnv) do(c *http.Client, host, method, path string, body any) (int, []byte, http.Header) {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		data, _ := json.Marshal(b)
		rd = bytes.NewReader(data)
	}
	req, _ := http.NewRequest(method, "https://"+host+path, rd)
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data, resp.Header
}

func (e *hubEnv) admin(method, path string, body any) (int, []byte) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		switch b := body.(type) {
		case []byte:
			rd = bytes.NewReader(b)
		default:
			data, _ := json.Marshal(b)
			rd = bytes.NewReader(data)
		}
	}
	req, _ := http.NewRequest(method, "http://"+e.adminAddr+path, rd)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func (e *hubEnv) fault(spec string) {
	e.t.Helper()
	f, err := parseFault(spec)
	if err != nil {
		e.t.Fatal(err)
	}
	if code, body := e.admin("POST", "/admin/faults", f); code != 204 {
		e.t.Fatalf("fault: %d %s", code, body)
	}
}

func (e *hubEnv) wantStatus(c *http.Client, host, method, path string, body any, want int) []byte {
	e.t.Helper()
	code, data, _ := e.do(c, host, method, path, body)
	if code != want {
		e.t.Fatalf("%s %s: %d (want %d) %s", method, path, code, want, data)
	}
	return data
}

// ---- a test agent that enrols ----

type testAgent struct {
	key    ed25519.PrivateKey
	csr    []byte
	x      map[string]string
	fp     map[string]string
	reqID  string
	cert   tls.Certificate
	result map[string]any
}

func newTestAgent(t *testing.T) *testAgent {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	a := &testAgent{key: priv, reqID: b64url(random(16))}
	a.setKey(t, pub, priv, "e-1")
	a.fp = map[string]string{"machine_id": hex.EncodeToString(sha([]byte("m1")))}
	return a
}

func (a *testAgent) setKey(t *testing.T, pub ed25519.PublicKey, priv ed25519.PrivateKey, xid string) {
	t.Helper()
	a.key = priv
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	a.csr = csr
	xp := random(32)
	parsed, _ := x509.ParseCertificateRequest(csr)
	proof := ed25519.Sign(priv, append(append([]byte(x25519ProofLabel), xp...), sha(parsed.Raw)...))
	a.x = map[string]string{"key_id": xid, "public": base64.StdEncoding.EncodeToString(xp), "proof": base64.StdEncoding.EncodeToString(proof)}
}

func (a *testAgent) enrolBody(token string) map[string]any {
	return map[string]any{"request_id": a.reqID, "enrolment_jwt": token, "fingerprint": a.fp,
		"csr_pem": string(pemEncode("CERTIFICATE REQUEST", a.csr)), "x25519": a.x, "os": "linux"}
}

func (a *testAgent) take(t *testing.T, result []byte) {
	t.Helper()
	if err := hubschema.Validate("enrol-result", result); err != nil {
		t.Fatalf("%v: %s", err, result)
	}
	json.Unmarshal(result, &a.result)
	if a.result["result"] != "issued" {
		return
	}
	block, _ := pemDecodeBytes(a.result["certificate_pem"].(string))
	a.cert = tls.Certificate{Certificate: [][]byte{block}, PrivateKey: a.key}
}

func pemDecodeBytes(s string) ([]byte, error) { return pemDecode(s, "CERTIFICATE") }

func (e *hubEnv) token(t *testing.T, args ...string) string {
	t.Helper()
	return strings.TrimSpace(must(t, append([]string{"enrol-token", "-backend", filepath.Join(e.dir, "backend.json"), "-tenant", "acme", "-group", "web"}, args...)...))
}

func (e *hubEnv) enrolAgent(t *testing.T, a *testAgent, token string) {
	t.Helper()
	c := e.client(nil)
	e.wantStatus(c, e.enrol, "GET", "/v1/enrol/"+a.reqID, nil, 404)
	data := e.wantStatus(c, e.enrol, "POST", "/v1/enrol", a.enrolBody(token), 202)
	if err := hubschema.Validate("enrol-accepted", data); err != nil {
		t.Fatal(err)
	}
	a.take(t, e.wantStatus(c, e.enrol, "GET", "/v1/enrol/"+a.reqID, nil, 200))
}

func syncBodyFor(id string, hash string, versions map[string]int64) map[string]any {
	m := map[string]any{"agent_id": id, "agent_version": "0.0.1", "os": "linux", "clock": time.Now().UTC().Format(time.RFC3339),
		"collectors": []string{}, "hash": hash, "state": "applied", "collector_status": map[string]any{}}
	if versions != nil {
		m["key_set_versions"] = versions
	}
	return m
}

// ---- tests ----

func TestEnrolRenewDecommission(t *testing.T) {
	e := startHub(t, "-cert-ttl", "1h", "-grace", "48h")
	a := newTestAgent(t)
	tok := e.token(t, "-agent", "a-enrolled1")
	e.enrolAgent(t, a, tok)
	if a.result["agent_id"] != "a-enrolled1" || a.result["binding_level"] != "reported" {
		t.Fatalf("%v", a.result)
	}
	c := e.client(&a.cert)
	leaf, _ := x509.ParseCertificate(a.cert.Certificate[0])
	if got := leaf.URIs[0].String(); got != "spiffe://imas.test/t/acme/g/web/e/a-enrolled1" {
		t.Fatal(got)
	}

	// The same request again is the same answer; another body under its id is not.
	e.wantStatus(e.client(nil), e.enrol, "POST", "/v1/enrol", a.enrolBody(tok), 202)
	other := a.enrolBody(tok)
	other["os"] = "windows"
	e.wantStatus(e.client(nil), e.enrol, "POST", "/v1/enrol", other, 409)
	// request_id needs 128 bits that look random.
	for _, bad := range []string{"short", strings.Repeat("A", 22), "not base64url!!!!!!!!!!!!"} {
		weak := newTestAgent(t)
		weak.reqID = bad
		e.wantStatus(e.client(nil), e.enrol, "POST", "/v1/enrol", weak.enrolBody(e.token(t)), 400)
	}
	// A used-up token, a bad token and a bad proof.
	b := newTestAgent(t)
	e.wantStatus(e.client(nil), e.enrol, "POST", "/v1/enrol", b.enrolBody(tok), 401)
	e.wantStatus(e.client(nil), e.enrol, "POST", "/v1/enrol", b.enrolBody(tok[:len(tok)-2]+"AA"), 401)
	b.x["proof"] = a.x["proof"]
	e.wantStatus(e.client(nil), e.enrol, "POST", "/v1/enrol", b.enrolBody(e.token(t)), 400)

	// Sync: first contact brings the key sets; then nothing is newer.
	data := e.wantStatus(c, e.agent, "POST", "/v1/agent/sync", syncBodyFor("a-enrolled1", configsyncEmpty, map[string]int64{}), 200)
	if err := hubschema.Validate("sync-response", data); err != nil {
		t.Fatalf("%v %s", err, data)
	}
	var resp struct {
		KeySets map[string]json.RawMessage `json:"key_sets"`
	}
	json.Unmarshal(data, &resp)
	if len(resp.KeySets) != 3 {
		t.Fatalf("%s", data)
	}
	e.wantStatus(c, e.agent, "POST", "/v1/agent/sync", syncBodyFor("a-enrolled1", configsyncEmpty, map[string]int64{"config": 1, "release": 1, "job": 1}), 204)
	// An agent id that is not the certificate's.
	e.wantStatus(c, e.agent, "POST", "/v1/agent/sync", syncBodyFor("a-other", configsyncEmpty, nil), 400)

	// Fingerprint and continuity.
	body := syncBodyFor("a-enrolled1", configsyncEmpty, map[string]int64{"config": 1, "release": 1, "job": 1})
	body["fingerprint"] = a.fp
	c0 := firstContinuity(a.reqID, a.fp["machine_id"])
	body["continuity"] = map[string]any{"n": 0, "value": c0}
	e.wantStatus(c, e.agent, "POST", "/v1/agent/sync", body, 204)
	body["continuity"] = map[string]any{"n": 1, "value": continuityValue(c0, a.fp["machine_id"])}
	e.wantStatus(c, e.agent, "POST", "/v1/agent/sync", body, 204)
	body["continuity"] = map[string]any{"n": 1, "value": strings.Repeat("0", 64)} // a clone that diverged
	e.wantStatus(c, e.agent, "POST", "/v1/agent/sync", body, 409)
	body["continuity"] = map[string]any{"n": 2, "value": continuityValue(continuityValue(c0, a.fp["machine_id"]), a.fp["machine_id"])}
	e.wantStatus(c, e.agent, "POST", "/v1/agent/sync", body, 204)
	body["fingerprint"] = map[string]string{"machine_id": strings.Repeat("a", 64)}
	e.wantStatus(c, e.agent, "POST", "/v1/agent/sync", body, 409)

	// Renewal with the current key, over mTLS; the new certificate works.
	oldKey := a.key
	a2 := &testAgent{}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	a2.setKey(t, pub, priv, "e-2")
	// Signed with the old key: the signature is made with a.key, the CSR is a2's.
	signRenew := func(label, withCert string) []byte {
		ts := time.Now().Unix()
		parsed, _ := x509.ParseCertificateRequest(a2.csr)
		sig := ed25519.Sign(oldKey, sha([]byte(fmt.Sprintf("%s\nacme\n%s\n%d\n%s", label, "a-enrolled1", ts, hex.EncodeToString(sha(parsed.Raw))))))
		m := map[string]any{"csr_pem": string(pemEncode("CERTIFICATE REQUEST", a2.csr)), "x25519": a2.x, "ts": ts, "signature": base64.StdEncoding.EncodeToString(sig)}
		if withCert != "" {
			m["certificate_pem"] = withCert
		}
		return mustJSON(m)
	}
	e.wantStatus(c, e.agent, "POST", "/v1/renew", signRenew("renew-expired", ""), 401) // wrong label
	data = e.wantStatus(c, e.agent, "POST", "/v1/renew", signRenew("renew", ""), 200)
	a2.take(t, data)
	if a2.result["x25519_key_id"] != "e-2" {
		t.Fatalf("%v", a2.result)
	}
	e.wantStatus(e.client(&a2.cert), e.agent, "POST", "/v1/agent/sync", syncBodyFor("a-enrolled1", configsyncEmpty, map[string]int64{"config": 1, "release": 1, "job": 1}), 204)

	// Let every certificate expire: mTLS fails, grace renewal on the enrol host works.
	if code, _ := e.admin("POST", "/admin/clock", map[string]int64{"advance_s": 2 * 3600}); code != 204 {
		t.Fatal(code)
	}
	expired := e.client(&a2.cert)
	if _, err := expired.Post("https://"+e.agent+"/v1/agent/health", "application/json", strings.NewReader("{}")); err == nil {
		t.Fatal("an expired certificate was accepted")
	}
	a3 := &testAgent{}
	pub, priv, _ = ed25519.GenerateKey(rand.Reader)
	a3.setKey(t, pub, priv, "e-3")
	oldKey = a2.key
	ts := time.Now().Add(2 * time.Hour).Unix() // the hub's clock moved; so does the request's
	parsed, _ := x509.ParseCertificateRequest(a3.csr)
	sig := ed25519.Sign(oldKey, sha([]byte(fmt.Sprintf("renew-expired\nacme\na-enrolled1\n%d\n%s", ts, hex.EncodeToString(sha(parsed.Raw))))))
	graceBody := map[string]any{"csr_pem": string(pemEncode("CERTIFICATE REQUEST", a3.csr)), "x25519": a3.x, "ts": ts,
		"signature": base64.StdEncoding.EncodeToString(sig)}
	// The certificate in the body is the one a2 holds (the first was replaced).
	graceBody["certificate_pem"] = string(pemEncode("CERTIFICATE", a2.cert.Certificate[0]))
	data = e.wantStatus(e.client(nil), e.enrol, "POST", "/v1/renew-expired", graceBody, 200)
	a3.take(t, data)
	// Too long after expiry: refused.
	e.admin("POST", "/admin/clock", map[string]int64{"advance_s": 3 * 24 * 3600})
	graceBody["ts"] = time.Now().Add(2*time.Hour + 72*time.Hour).Unix()
	e.wantStatus(e.client(nil), e.enrol, "POST", "/v1/renew-expired", graceBody, 403)
}

const configsyncEmpty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func mustJSON(v any) []byte { d, _ := json.Marshal(v); return d }

func TestDecommission(t *testing.T) {
	e := startHub(t, "-enrol", "manual")
	a := newTestAgent(t)
	c := e.client(nil)
	e.wantStatus(c, e.enrol, "POST", "/v1/enrol", a.enrolBody(e.token(t, "-agent", "a-dec1")), 202)
	e.wantStatus(c, e.enrol, "GET", "/v1/enrol/"+a.reqID, nil, 404) // undecided
	if code, body := e.admin("POST", "/admin/enrol/"+a.reqID, map[string]string{"result": "issued"}); code != 204 {
		t.Fatal(code, string(body))
	}
	a.take(t, e.wantStatus(c, e.enrol, "GET", "/v1/enrol/"+a.reqID, nil, 200))
	mc := e.client(&a.cert)

	ts := time.Now().Unix()
	sig := ed25519.Sign(a.key, sha([]byte(fmt.Sprintf("decommission\nacme\n%s\n%d", "a-dec1", ts))))
	req := map[string]any{"agent_id": "a-dec1", "ts": ts, "signature": base64.StdEncoding.EncodeToString(sig)}
	bad := map[string]any{"agent_id": "a-dec1", "ts": ts + 1, "signature": req["signature"]}
	e.wantStatus(mc, e.agent, "POST", "/v1/decommission", bad, 401)
	e.wantStatus(mc, e.agent, "POST", "/v1/decommission", req, 204)
	e.wantStatus(mc, e.agent, "POST", "/v1/decommission", req, 204) // repeating is fine
	e.wantStatus(mc, e.agent, "GET", "/v1/jobs/pending", nil, 403)
	var res map[string]string
	json.Unmarshal(e.wantStatus(c, e.enrol, "GET", "/v1/enrol/"+a.reqID, nil, 200), &res)
	if res["result"] != "decommissioned" {
		t.Fatal(res)
	}

	// A refused request.
	b := newTestAgent(t)
	e.wantStatus(c, e.enrol, "POST", "/v1/enrol", b.enrolBody(e.token(t)), 202)
	e.admin("POST", "/admin/enrol/"+b.reqID, map[string]string{"result": "refused", "reason": "not on the list"})
	data := e.wantStatus(c, e.enrol, "GET", "/v1/enrol/"+b.reqID, nil, 200)
	if err := hubschema.Validate("enrol-result", data); err != nil || !strings.Contains(string(data), "not on the list") {
		t.Fatal(err, string(data))
	}
}

func TestVerifiedBinding(t *testing.T) {
	for _, accept := range []bool{false, true} {
		e := startHub(t, fmt.Sprintf("-accept-binding=%v", accept))
		c := e.client(nil)
		var n map[string]string
		json.Unmarshal(e.wantStatus(c, e.enrol, "POST", "/v1/enrol/nonce", nil, 200), &n)
		a := newTestAgent(t)
		body := a.enrolBody(e.token(t))
		body["binding"] = map[string]any{"nonce": n["nonce"], "provider": "aws", "document": "x"}
		e.wantStatus(c, e.enrol, "POST", "/v1/enrol", body, 202)
		a.take(t, e.wantStatus(c, e.enrol, "GET", "/v1/enrol/"+a.reqID, nil, 200))
		want := "reported"
		if accept {
			want = "verified-fake" // never "verified": nothing was checked
		}
		if a.result["binding_level"] != want {
			t.Fatal(a.result)
		}
		// A nonce works once.
		b := newTestAgent(t)
		body = b.enrolBody(e.token(t))
		body["binding"] = map[string]any{"nonce": n["nonce"], "provider": "aws", "document": "x"}
		e.wantStatus(c, e.enrol, "POST", "/v1/enrol", body, 400)
	}
}

// makeJob writes a job from an example spec.
func makeJob(t *testing.T, e *hubEnv, example string) []byte {
	t.Helper()
	ex := filepath.Join(e.dir, "examples")
	if _, err := os.Stat(ex); err != nil {
		must(t, "examples", "-dir", ex)
	}
	out := filepath.Join(e.dir, fmt.Sprintf("job-%d.json", time.Now().UnixNano()))
	must(t, "job", "-backend", filepath.Join(e.dir, "backend.json"), "-spec", filepath.Join(ex, example), "-out", out)
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestJobsLeasesResultsAndFaults(t *testing.T) {
	e := startHub(t)
	c := e.client(e.initCert())
	raw := makeJob(t, e, "shell.yaml")
	var job envelope.Job
	json.Unmarshal(raw, &job)
	if code, body := e.admin("POST", "/admin/jobs", raw); code != 204 {
		t.Fatal(code, string(body))
	}
	if code, _ := e.admin("POST", "/admin/jobs", raw); code != 400 {
		t.Fatal("a job was queued twice")
	}
	var pubs []publication
	_, data := e.admin("GET", "/admin/publications", nil)
	json.Unmarshal(data, &pubs)
	if len(pubs) != 1 || pubs[0].Channel != "job:acme:a-test0001" || hubschema.Validate("job-notification", pubs[0].Data) != nil {
		t.Fatalf("%+v", pubs)
	}

	data = e.wantStatus(c, e.agent, "GET", "/v1/jobs/pending", nil, 200)
	if err := hubschema.Validate("jobs-pending", data); err != nil || !strings.Contains(string(data), job.JobID) {
		t.Fatal(err, string(data))
	}
	path := fmt.Sprintf("/v1/jobs/%s/%d", job.JobID, job.Attempt)
	got := e.wantStatus(c, e.agent, "GET", path, nil, 200)
	if err := hubschema.Validate("job.v1", got); err != nil {
		t.Fatal(err)
	}
	keys := map[string][]byte{job.KeyID: nil}
	b, _ := loadBackend(filepath.Join(e.dir, "backend.json"))
	keys[job.KeyID] = ed25519.NewKeyFromSeed(b.SignSeed).Public().(ed25519.PublicKey)
	if _, err := envelope.VerifyJob(got, keys); err != nil {
		t.Fatal(err)
	}
	e.wantStatus(c, e.agent, "GET", "/v1/jobs/"+job.JobID+"/latest", nil, 200)
	e.wantStatus(c, e.agent, "GET", "/v1/jobs/nope/1", nil, 404)
	data = e.wantStatus(c, e.agent, "POST", path+"/lease", nil, 200)
	if err := hubschema.Validate("lease-response", data); err != nil {
		t.Fatal(err)
	}

	// Faults: a 503 twice, a lost response, garbage, a tampered signature.
	e.fault("GET /v1/jobs/pending=status:503:7,times=2")
	code, _, hdr := e.do(c, e.agent, "GET", "/v1/jobs/pending", nil)
	if code != 503 || hdr.Get("Retry-After") != "7" {
		t.Fatal(code, hdr)
	}
	e.wantStatus(c, e.agent, "GET", "/v1/jobs/pending", nil, 503)
	e.wantStatus(c, e.agent, "GET", "/v1/jobs/pending", nil, 200)
	e.fault("GET /v1/jobs/{job_id}/{attempt}=tamper,times=1")
	got = e.wantStatus(c, e.agent, "GET", path, nil, 200)
	if _, err := envelope.VerifyJob(got, keys); err == nil {
		t.Fatal("a tampered job verified")
	}
	e.fault("GET /v1/jobs/pending=garbage,times=1")
	if data = e.wantStatus(c, e.agent, "GET", "/v1/jobs/pending", nil, 200); json.Valid(data) {
		t.Fatal("garbage fault sent valid JSON")
	}
	fresh := e.client(e.initCert())
	fresh.Transport.(*http.Transport).DisableKeepAlives = true // a client retries a GET on a reused connection
	e.fault("GET /v1/jobs/pending=drop,times=1")
	if _, err := fresh.Get("https://" + e.agent + "/v1/jobs/pending"); err == nil {
		t.Fatal("dropped connection answered")
	}
	e.fault("GET /v1/jobs/pending=truncate,times=1")
	if resp, err := fresh.Get("https://" + e.agent + "/v1/jobs/pending"); err == nil {
		if _, err := io.ReadAll(resp.Body); err == nil {
			t.Fatal("truncated body read to the end")
		}
	}
	e.fault("GET /v1/jobs/pending=delay:300,times=1")
	start := time.Now()
	e.wantStatus(c, e.agent, "GET", "/v1/jobs/pending", nil, 200)
	if time.Since(start) < 300*time.Millisecond {
		t.Fatal("no delay")
	}

	// A result: the response to the first post is lost, the retry is accepted.
	var cfg agent.Config
	raw2, _ := os.ReadFile(filepath.Join(e.dir, "agent.json"))
	json.Unmarshal(raw2, &cfg)
	res := envelope.Result{JobID: job.JobID, Attempt: job.Attempt, Tenant: job.Tenant, AgentID: job.AgentID, Type: job.Type,
		Version: 1, Status: "succeeded", StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC()}
	rec, err := envelope.SealResult(res, job.ResultKey, []byte(`{"stdout":"hello"}`), ed25519.NewKeyFromSeed(cfg.SignSeed))
	if err != nil {
		t.Fatal(err)
	}
	e.fault("POST /v1/jobs/{job_id}/{attempt}/result=drop-after,times=1")
	if _, err := c.Post("https://"+e.agent+path+"/result", "application/json", bytes.NewReader(rec)); err == nil {
		t.Fatal("response arrived")
	}
	e.wantStatus(c, e.agent, "POST", path+"/result", rec, 204) // same record: fine
	rec2, _ := envelope.SealResult(res, job.ResultKey, []byte(`{"stdout":"other"}`), ed25519.NewKeyFromSeed(cfg.SignSeed))
	e.wantStatus(c, e.agent, "POST", path+"/result", rec2, 409)
	bad := append([]byte(nil), rec...)
	bad[len(bad)/2] ^= 1
	e.wantStatus(c, e.agent, "POST", path+"/result", bad, 400)
	data = e.wantStatus(c, e.agent, "GET", "/v1/jobs/pending", nil, 200)
	if strings.Contains(string(data), job.JobID) {
		t.Fatal("finished job still pending")
	}
	e.wantStatus(c, e.agent, "POST", path+"/lease", nil, 409)
	// The cap is exactly 5,000,000 bytes: at the cap the body is read (and is not
	// a record), one byte over it is refused as too large.
	e.wantStatus(c, e.agent, "POST", path+"/result", bytes.Repeat([]byte("x"), envelope.MaxRecord), 400)
	e.wantStatus(c, e.agent, "POST", path+"/result", bytes.Repeat([]byte("x"), envelope.MaxRecord+1), 413)
	// After a final result a "started" is refused.
	started := res
	started.Status = "started"
	recS, _ := envelope.SealResult(started, job.ResultKey, []byte(`{}`), ed25519.NewKeyFromSeed(cfg.SignSeed))
	e.wantStatus(c, e.agent, "POST", path+"/result", recS, 409)
}

func TestHealthUpdateAndSet(t *testing.T) {
	e := startHub(t)
	c := e.client(e.initCert())
	e.wantStatus(c, e.agent, "GET", "/v1/agent/desired-version", nil, 204)

	facts := map[string]any{"os": "linux", "arch": "amd64", "cpu_logical": 4, "mem_total_bytes": 8 << 30, "cloud": nil}
	fc, _ := canon.Marshal(facts)
	sum := sha(fc)
	doc := map[string]any{"type": "health.v1", "version": 1, "agent_id": "a-test0001", "ts": time.Now().Unix(), "facts_hash": hex.EncodeToString(sum), "facts": facts,
		"host": map[string]any{"uptime_s": 10, "cpu_permille": 5, "mem_used_bytes": 1000},
		"core": map[string]any{"rss_bytes": 1000, "cpu_permille": 1, "handles": 9}, "disks": []any{}}
	sign := func(d map[string]any) []byte {
		msg, err := canon.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		var cfg agent.Config
		raw, _ := os.ReadFile(filepath.Join(e.dir, "agent.json"))
		json.Unmarshal(raw, &cfg)
		out := map[string]any{}
		for k, v := range d {
			out[k] = v
		}
		out["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(cfg.SignSeed), msg))
		return mustJSON(out)
	}
	good := sign(doc)
	if err := hubschema.Validate("health-request", good); err != nil {
		t.Fatal(err)
	}
	e.wantStatus(c, e.agent, "POST", "/v1/agent/health", good, 204)
	e.wantStatus(c, e.agent, "POST", "/v1/agent/health", good, 409) // the same ts again: a replay
	doc["ts"] = time.Now().Unix() - 100
	e.wantStatus(c, e.agent, "POST", "/v1/agent/health", sign(doc), 409) // an older message
	doc["ts"] = time.Now().Unix() + 100
	e.wantStatus(c, e.agent, "POST", "/v1/agent/health", sign(doc), 204)
	delete(doc, "type")
	e.wantStatus(c, e.agent, "POST", "/v1/agent/health", sign(doc), 400) // no domain separator
	doc["type"] = "health.v1"
	doc["ts"] = time.Now().Unix() + 200
	doc["facts_hash"] = strings.Repeat("0", 64)
	e.wantStatus(c, e.agent, "POST", "/v1/agent/health", sign(doc), 400)
	e.wantStatus(c, e.agent, "POST", "/v1/agent/health", append(bytes.Repeat([]byte(" "), 16384), good...), 413)
	tampered := strings.Replace(string(good), `"uptime_s":10`, `"uptime_s":11`, 1)
	e.wantStatus(c, e.agent, "POST", "/v1/agent/health", []byte(tampered), 401)

	// A key-set rollover, and a tampered key set.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if code, body := e.admin("POST", "/admin/keysets", map[string]any{"name": "job", "version": 2,
		"keys": []map[string]any{{"key_id": "job-2", "public": pub}}}); code != 204 {
		t.Fatal(code, string(body))
	}
	data := e.wantStatus(c, e.agent, "POST", "/v1/agent/sync", syncBodyFor("a-test0001", configsyncEmpty, map[string]int64{"config": 1, "release": 1, "job": 1}), 200)
	if err := hubschema.Validate("sync-response", data); err != nil || strings.Contains(string(data), `"manifests"`) {
		t.Fatal(err, string(data))
	}
	var ks struct {
		KeySets map[string]struct {
			Version   int64
			Keys      []keyEntry
			SignedBy  string `json:"signed_by"`
			Signature []byte
		} `json:"key_sets"`
	}
	json.Unmarshal(data, &ks)
	k := ks.KeySets["job"]
	b, _ := loadBackend(filepath.Join(e.dir, "backend.json"))
	list := []any{}
	for _, key := range k.Keys {
		list = append(list, map[string]any{"key_id": key.KeyID, "public": base64.StdEncoding.EncodeToString(key.Public)})
	}
	msg, _ := canon.Marshal(map[string]any{"name": "job", "version": k.Version, "keys": list, "signed_by": k.SignedBy})
	if !ed25519.Verify(ed25519.NewKeyFromSeed(b.OfflineSeed).Public().(ed25519.PublicKey), msg, k.Signature) || k.Version != 2 {
		t.Fatal("key set signature does not verify")
	}
	e.fault("POST /v1/agent/sync=tamper,times=1")
	data = e.wantStatus(c, e.agent, "POST", "/v1/agent/sync", syncBodyFor("a-test0001", configsyncEmpty, map[string]int64{"config": 1, "release": 1, "job": 1}), 200)
	var ks2 struct {
		KeySets map[string]struct{ Signature []byte } `json:"key_sets"`
	}
	json.Unmarshal(data, &ks2)
	if bytes.Equal(ks2.KeySets["job"].Signature, k.Signature) {
		t.Fatal("tamper fault changed nothing")
	}
}

func readDoc(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "agent-hub-api.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The route table of the document and the routes the hub registers are the
// same set, and every row says fixed or carries a proposed tag.
func TestRouteTableMatchesHub(t *testing.T) {
	h := &hub{}
	h.agentMux()
	h.enrolMux()
	have := map[string]bool{}
	for _, r := range h.routes {
		have[r] = true
	}
	rowRE := regexp.MustCompile("^\\| (agent|enrol) \\| `((?:GET|POST|PUT|DELETE) [^`]+)` \\|.*\\| ([^|]+) \\|$")
	doc := map[string]bool{}
	for _, line := range strings.Split(readDoc(t), "\n") {
		m := rowRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key := m[1] + " " + m[2]
		if doc[key] {
			t.Errorf("route %s is listed twice", key)
		}
		doc[key] = true
		if !strings.Contains(m[3], "**fixed**") && !regexp.MustCompile(`\[P\d+\]`).MatchString(m[3]) {
			t.Errorf("route %s has no fixed or proposed status: %q", key, m[3])
		}
	}
	for r := range have {
		if !doc[r] {
			t.Errorf("the hub serves %s, the document's table does not list it", r)
		}
	}
	for r := range doc {
		if !have[r] {
			t.Errorf("the document lists %s, the hub does not serve it", r)
		}
	}
	if len(have) == 0 {
		t.Fatal("no routes")
	}
}

// Every proposed tag used in the document is in the closing list exactly once,
// the list is numbered 1..N without gaps, and it has nothing else.
func TestProposedListIsComplete(t *testing.T) {
	body, list, ok := strings.Cut(readDoc(t), "## Everything marked proposed")
	if !ok {
		t.Fatal("no closing list")
	}
	used := map[int]bool{}
	for _, m := range regexp.MustCompile(`\[P(\d+)\]`).FindAllStringSubmatch(body, -1) {
		n, _ := strconv.Atoi(m[1])
		used[n] = true
	}
	var order []int
	count := map[int]int{}
	for _, line := range strings.Split(list, "\n") {
		if m := regexp.MustCompile(`^- \[P(\d+)\] `).FindStringSubmatch(line); m != nil {
			n, _ := strconv.Atoi(m[1])
			order = append(order, n)
			count[n]++
		}
	}
	if len(used) == 0 || len(order) == 0 {
		t.Fatal("no tags")
	}
	for i, n := range order {
		if n != i+1 {
			t.Errorf("list entry %d is numbered P%d: the numbering must run 1, 2, 3, ... without gaps", i+1, n)
		}
		if count[n] != 1 {
			t.Errorf("P%d is in the closing list %d times", n, count[n])
		}
	}
	for n := range used {
		if count[n] == 0 {
			t.Errorf("P%d is used but not listed", n)
		}
	}
	for n := range count {
		if !used[n] {
			t.Errorf("P%d is listed but never used", n)
		}
	}
}

func TestAdminIsLoopbackOnly(t *testing.T) {
	for addr, ok := range map[string]bool{"127.0.0.1:0": true, "[::1]:0": true, "0.0.0.0:0": false, "localhost:0": false, "10.0.0.1:0": false, ":0": false} {
		if err := loopbackOnly(addr); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
	dir := t.TempDir()
	must(t, "init", "-dir", dir)
	err := serveHub(context.Background(), []string{"-backend", filepath.Join(dir, "backend.json"), "-admin-addr", "0.0.0.0:0"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("non-loopback admin address accepted: %v", err)
	}
	// A browser tricked by DNS rebinding sends another Host header.
	e := startHub(t)
	for host, want := range map[string]int{e.adminAddr: 200, "localhost:80": 200, "evil.example": 403, "evil.example:" + e.adminAddr[strings.LastIndex(e.adminAddr, ":")+1:]: 403, "10.1.2.3": 403} {
		req, _ := http.NewRequest("GET", "http://"+e.adminAddr+"/admin/log", nil)
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("Host %q: %d, want %d", host, resp.StatusCode, want)
		}
	}
}

// A refusal never echoes what the client sent: the body carries a code and a
// fixed message, the detail is in the hub's log.
func TestErrorsDoNotEchoInput(t *testing.T) {
	e := startHub(t)
	c := e.client(nil)
	secret := "S3CR3T-marker-value"
	code, body, _ := e.do(c, e.enrol, "POST", "/v1/enrol", map[string]any{"request_id": secret, "enrolment_jwt": secret, "unknown": secret})
	if code != 400 || strings.Contains(string(body), secret) {
		t.Fatal(code, string(body))
	}
	a := newTestAgent(t)
	for _, tok := range []string{secret + "." + secret + "." + secret, e.token(t, "-aud", "someone.else")} {
		code, body, _ = e.do(c, e.enrol, "POST", "/v1/enrol", a.enrolBody(tok))
		if code != 401 || strings.Contains(string(body), secret) || strings.Contains(string(body), "audience") {
			t.Fatal(code, string(body))
		}
		if err := hubschema.Validate("error", body); err != nil {
			t.Fatal(err, string(body))
		}
	}
	_, data := e.admin("GET", "/admin/log", nil)
	if !strings.Contains(string(data), "wrong audience") {
		t.Fatalf("the reason is not in the hub's log: %s", data)
	}
}

// A lapsed lease alone changes nothing; a later attempt plus a lapsed lease
// makes the earlier attempt's result lose.
func TestLeaseIsEnforced(t *testing.T) {
	e := startHub(t, "-lease", "300ms")
	c := e.client(e.initCert())
	raw := makeJob(t, e, "shell.yaml")
	var job envelope.Job
	json.Unmarshal(raw, &job)
	e.admin("POST", "/admin/jobs", raw)
	p1 := fmt.Sprintf("/v1/jobs/%s/%d", job.JobID, job.Attempt)
	e.wantStatus(c, e.agent, "POST", p1+"/lease", nil, 200)
	time.Sleep(400 * time.Millisecond) // the lease lapses

	b, _ := loadBackend(filepath.Join(e.dir, "backend.json"))
	var cfg agent.Config
	cfgRaw, _ := os.ReadFile(filepath.Join(e.dir, "agent.json"))
	json.Unmarshal(cfgRaw, &cfg)
	mk := func(j envelope.Job) []byte {
		rec, err := envelope.SealJob(j, encKeyID, b.AgentEncPub, []byte(`{"action":"shell","with":{"command":"echo"}}`), ed25519.NewKeyFromSeed(b.SignSeed))
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	result := func(attempt int) []byte {
		rec, err := envelope.SealResult(envelope.Result{JobID: job.JobID, Attempt: attempt, Tenant: job.Tenant, AgentID: job.AgentID, Type: job.Type,
			Version: 1, Status: "succeeded", StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC()}, job.ResultKey, []byte(`{}`), ed25519.NewKeyFromSeed(cfg.SignSeed))
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	// Lapsed but not replaced: the result is still accepted.
	e.wantStatus(c, e.agent, "POST", p1+"/lease", nil, 200)
	time.Sleep(400 * time.Millisecond)
	// The backend now queues attempt 2.
	j2 := job
	j2.Attempt, j2.Signature = 2, nil
	if code, body := e.admin("POST", "/admin/jobs", mk(j2)); code != 204 {
		t.Fatal(code, string(body))
	}
	data := e.wantStatus(c, e.agent, "GET", "/v1/jobs/pending", nil, 200)
	if strings.Contains(string(data), `"attempt":1`) || !strings.Contains(string(data), `"attempt":2`) {
		t.Fatalf("a replaced attempt is still pending: %s", data)
	}
	e.wantStatus(c, e.agent, "POST", p1+"/lease", nil, 409)
	e.wantStatus(c, e.agent, "POST", p1+"/result", result(1), 409) // lapsed and replaced: lease_lost
	// The replacing attempt is fine.
	p2 := fmt.Sprintf("/v1/jobs/%s/2", job.JobID)
	e.wantStatus(c, e.agent, "POST", p2+"/result", result(2), 204)
}
