package configsync

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/settings"
)

type pki struct {
	caPEM, certPEM, keyPEM []byte
	srvCert                tls.Certificate
	pool                   *x509.CertPool
}

func newPKI(t *testing.T) pki {
	t.Helper()
	issue := func(tpl, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*ecdsa.PrivateKey, []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl.SerialNumber, _ = rand.Int(rand.Reader, big.NewInt(1<<62))
		tpl.NotBefore, tpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
		if parent == nil {
			parent, signer = tpl, k
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		return k, der
	}
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "test ca"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caKey, caDER := issue(ca, nil, nil)
	caCert, _ := x509.ParseCertificate(caDER)
	spiffe, _ := url.Parse("spiffe://imas.test/t/acme/g/web/e/a-1")
	cKey, cDER := issue(&x509.Certificate{Subject: pkix.Name{CommonName: "agent"}, URIs: []*url.URL{spiffe},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, caCert, caKey)
	sKey, sDER := issue(&x509.Certificate{Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost", "sync.test"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, caCert, caKey)
	ckDER, _ := x509.MarshalPKCS8PrivateKey(cKey)
	p := pki{
		caPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cDER}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ckDER}),
		srvCert: tls.Certificate{Certificate: [][]byte{sDER}, PrivateKey: sKey},
		pool:    x509.NewCertPool(),
	}
	p.pool.AddCert(caCert)
	return p
}

// server is a fake sync API that requires a client certificate.
type server struct {
	*httptest.Server
	mu       sync.Mutex
	resp     *Response
	status   int
	requests []Request
	peerURIs []string
}

func newServer(t *testing.T, p pki) *server {
	t.Helper()
	s := &server{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.Method != http.MethodPost || r.URL.Path != "/v1/agent/sync" {
			http.NotFound(w, r)
			return
		}
		for _, u := range r.TLS.PeerCertificates[0].URIs {
			s.peerURIs = append(s.peerURIs, u.String())
		}
		var req Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad", 400)
			return
		}
		s.requests = append(s.requests, req)
		if s.status != 0 {
			w.WriteHeader(s.status)
			return
		}
		if s.resp == nil || s.resp.Hash == req.Hash {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		json.NewEncoder(w).Encode(s.resp)
	}))
	s.Server.TLS = &tls.Config{Certificates: []tls.Certificate{p.srvCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: p.pool}
	s.Server.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func (s *server) serve(r Response) { s.mu.Lock(); s.resp = &r; s.mu.Unlock() }
func (s *server) last() Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests[len(s.requests)-1]
}

type env struct {
	t      *testing.T
	fx     *fixture
	srv    *server
	cfg    settings.ConfigSync
	fb, al string // config dirs
}

func newEnv(t *testing.T) *env {
	t.Helper()
	p := newPKI(t)
	dir := t.TempDir()
	for name, data := range map[string][]byte{"ca.crt": p.caPEM, "agent.crt": p.certPEM, "agent.key": p.keyPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fx := newFixture(t)
	fx.now = time.Now() // the real clock is what the syncer uses
	fx.opts.NotAfter = fx.now.Add(time.Hour)
	srv := newServer(t, p)
	e := &env{t: t, fx: fx, srv: srv, fb: filepath.Join(dir, "fb"), al: filepath.Join(dir, "alloy")}
	e.cfg = settings.ConfigSync{
		Tenant: "acme", Group: "web", AgentID: "a-1", AgentVersion: "test",
		StateDir: filepath.Join(dir, "state"), LockFile: filepath.Join(dir, "agent.lock"),
		Sync: settings.Sync{
			URL: srv.URL, CAFile: filepath.Join(dir, "ca.crt"), CertFile: filepath.Join(dir, "agent.crt"),
			KeyFile: filepath.Join(dir, "agent.key"), ConfigKeys: map[string][]byte{"k1": fx.pub}, PollSeconds: 1,
		},
		Collectors: map[string]settings.Collector{"fluent-bit": fakeCollector(e.fb), "alloy": fakeCollector(e.al)},
	}
	os.MkdirAll(e.cfg.StateDir, 0o700)
	return e
}

func (e *env) syncer() *syncer {
	e.t.Helper()
	s, err := newSyncer(e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) once(s *syncer) (bool, error) {
	e.t.Helper()
	return s.once(context.Background())
}

func (e *env) set(counter int64, shared, own []Source) Response {
	e.fx.opts.Counter = counter
	return e.fx.build(e.t, shared, own)
}

func TestOnceAppliesAndReports(t *testing.T) {
	e := newEnv(t)
	r := e.set(1, nil, []Source{src("fluent-bit", "010-a.conf", "a\n", 1), src("alloy", "010-b.alloy", "b\n", 1)})
	e.srv.serve(r)
	s := e.syncer()
	applied, err := e.once(s)
	if err != nil || !applied {
		t.Fatalf("applied=%v err=%v", applied, err)
	}
	if got := readDir(t, e.fb); got["010-a.conf"] != "a\n" {
		t.Fatalf("fluent-bit dir: %v", got)
	}
	if got := readDir(t, e.al); got["010-b.alloy"] != "b\n" {
		t.Fatalf("alloy dir: %v", got)
	}
	// The first request had no hash; the next one reports the set and gets 204.
	if q := e.srv.requests[0]; q.Hash != "" || q.AgentID != "a-1" || len(q.Collectors) != 2 || q.OS == "" || q.Clock == "" {
		t.Fatalf("first request: %+v", q)
	}
	applied, err = e.once(s)
	if err != nil || applied {
		t.Fatalf("second poll: %v %v", applied, err)
	}
	q := e.srv.last()
	if q.Hash != r.Hash || q.State != StateApplied {
		t.Fatalf("report: %+v", q)
	}
	for _, n := range []string{"fluent-bit", "alloy"} {
		cs := q.CollectorStatus[n]
		if cs.State != StateApplied || cs.Health != HealthHealthy || cs.LastGoodHash != r.Hash {
			t.Fatalf("%s: %+v", n, cs)
		}
	}
	// The client certificate carried the identity, over mTLS.
	if len(e.srv.peerURIs) == 0 || e.srv.peerURIs[0] != "spiffe://imas.test/t/acme/g/web/e/a-1" {
		t.Fatalf("peer: %v", e.srv.peerURIs)
	}
}

// Check 8: a response that fails verification applies nothing, and the
// highest counters and versions survive a restart.
func TestOnceRefusesBadSets(t *testing.T) {
	good := func(e *env) Response {
		return e.set(5, nil, []Source{src("fluent-bit", "010-a.conf", "a\n", 2), src("alloy", "010-b.alloy", "b\n", 2)})
	}
	cases := map[string]func(e *env, r *Response){
		"bad file signature":     func(e *env, r *Response) { r.Files[0].Signature[0] ^= 1 },
		"bad manifest signature": func(e *env, r *Response) { r.Manifests[0].Signature[0] ^= 1 },
		"missing file":           func(e *env, r *Response) { r.Files = r.Files[:1] },
		"extra file": func(e *env, r *Response) {
			x, _ := SignFile(e.fx.priv, File{Tenant: "acme", Collector: "alloy", Name: "030-x", Encoding: "utf-8", Content: "x", SHA256: ContentHash([]byte("x")), Version: 1, KeyID: "k1"}, "web")
			r.Files = append(r.Files, x)
		},
		"older counter": func(e *env, r *Response) { *r = e.set(4, nil, []Source{src("fluent-bit", "010-a.conf", "evil\n", 2)}) },
		"older file version": func(e *env, r *Response) {
			*r = e.set(6, nil, []Source{src("fluent-bit", "010-a.conf", "evil\n", 1)})
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.srv.serve(good(e))
			s := e.syncer()
			if _, err := e.once(s); err != nil {
				t.Fatal(err)
			}
			before := map[string]string{"fb": readDir(t, e.fb)["010-a.conf"], "al": readDir(t, e.al)["010-b.alloy"]}
			goodHash := s.st.Hash

			bad := good(e)
			mutate(e, &bad)
			if bad.Hash == goodHash {
				bad.Hash = "0000"
			}
			e.srv.serve(bad)
			// A new syncer, as after a restart: the state is read from disk.
			s = e.syncer()
			applied, err := e.once(s)
			if err != nil || applied {
				t.Fatalf("applied=%v err=%v", applied, err)
			}
			if readDir(t, e.fb)["010-a.conf"] != before["fb"] || readDir(t, e.al)["010-b.alloy"] != before["al"] {
				t.Fatal("a refused set changed a collector's files")
			}
			if reloads(t, e.fb) != 1 || reloads(t, e.al) != 1 {
				t.Fatal("a refused set reloaded a collector")
			}
			e.once(s)
			q := e.srv.last()
			if q.State != StateFailed || q.Reason == "" || q.Hash != goodHash {
				t.Fatalf("report: %+v", q)
			}
		})
	}
}

// Check 7, with fakes: a failing collector does not affect the others.
func TestOnceFailingCollectorIsolated(t *testing.T) {
	e := newEnv(t)
	e.srv.serve(e.set(1, nil, []Source{src("fluent-bit", "010-a.conf", "a\n", 1), src("alloy", "010-b.alloy", "b\n", 1)}))
	s := e.syncer()
	if _, err := e.once(s); err != nil {
		t.Fatal(err)
	}
	first := s.st.Hash

	e.srv.serve(e.set(2, nil, []Source{src("fluent-bit", "010-a.conf", "FAILRELOAD\n", 2), src("alloy", "010-b.alloy", "b2\n", 2)}))
	if applied, err := e.once(s); err != nil || !applied {
		t.Fatalf("%v %v", applied, err)
	}
	if got := readDir(t, e.fb)["010-a.conf"]; got != "a\n" {
		t.Fatalf("fluent-bit not rolled back: %q", got)
	}
	if got := readDir(t, e.al)["010-b.alloy"]; got != "b2\n" {
		t.Fatalf("alloy was affected by the other's failure: %q", got)
	}
	e.once(s) // reports
	q := e.srv.last()
	second := s.st.Hash
	if q.State != StateFailed {
		t.Fatalf("state %s", q.State)
	}
	fb, al := q.CollectorStatus["fluent-bit"], q.CollectorStatus["alloy"]
	if fb.State != StateFailed || fb.LastGoodHash != first || fb.Reason == "" || fb.Health != HealthHealthy {
		t.Fatalf("fluent-bit: %+v", fb)
	}
	if al.State != StateApplied || al.LastGoodHash != second {
		t.Fatalf("alloy: %+v", al)
	}
}

func TestOnceExpiredKeepsLastGood(t *testing.T) {
	e := newEnv(t)
	e.srv.serve(e.set(1, nil, []Source{src("fluent-bit", "010-a.conf", "a\n", 1)}))
	s := e.syncer()
	if _, err := e.once(s); err != nil {
		t.Fatal(err)
	}
	e.fx.opts.NotAfter = time.Now().Add(-time.Minute)
	e.srv.serve(e.set(2, nil, []Source{src("fluent-bit", "010-a.conf", "b\n", 2)}))
	applied, err := e.once(s)
	if err != nil || applied {
		t.Fatalf("%v %v", applied, err)
	}
	if readDir(t, e.fb)["010-a.conf"] != "a\n" {
		t.Fatal("an expired set was applied")
	}
	e.once(s)
	if q := e.srv.last(); q.State != StateStale {
		t.Fatalf("state %s", q.State)
	}
}

func TestOnceStatusErrorsBackOff(t *testing.T) {
	e := newEnv(t)
	e.srv.status = 503
	s := e.syncer()
	if _, err := e.once(s); err == nil {
		t.Fatal("503 was not an error")
	}
	e.srv.status = 302
	if _, err := e.once(s); err == nil {
		t.Fatal("a redirect was followed or accepted")
	}
}

func TestClientTrustsOnlyItsCA(t *testing.T) {
	e := newEnv(t)
	other := newPKI(t)
	if err := os.WriteFile(e.cfg.Sync.CAFile, other.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	s := e.syncer()
	if _, err := e.once(s); err == nil {
		t.Fatal("a server from another CA was trusted")
	}
}

func TestClientNeedsHTTPS(t *testing.T) {
	e := newEnv(t)
	e.cfg.Sync.URL = "http://127.0.0.1:1"
	if _, err := newSyncer(e.cfg); err == nil {
		t.Fatal("http accepted")
	}
}

func TestCheckSettings(t *testing.T) {
	e := newEnv(t)
	bad := e.cfg
	bad.Collectors = map[string]settings.Collector{"alloy": {ConfigDir: "x"}}
	if CheckSettings(bad) == nil {
		t.Fatal("collector without steps accepted")
	}
	bad = e.cfg
	bad.Sync.ConfigKeys = nil
	if CheckSettings(bad) == nil {
		t.Fatal("no keys accepted")
	}
	bad = e.cfg
	bad.Collectors = nil
	if CheckSettings(bad) == nil {
		t.Fatal("no collectors accepted")
	}
}

// The loop polls, applies, polls again right away, and stops with its context.
func TestRunLoop(t *testing.T) {
	e := newEnv(t)
	r := e.set(1, nil, []Source{src("alloy", "010-b.alloy", "b\n", 1)})
	e.srv.serve(r)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, e.cfg) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		e.srv.mu.Lock()
		n := len(e.srv.requests)
		var reported bool
		if n >= 2 {
			reported = e.srv.requests[n-1].Hash == r.Hash
		}
		e.srv.mu.Unlock()
		if reported {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("no report of the applied set")
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if readDir(t, e.al)["010-b.alloy"] != "b\n" {
		t.Fatal("not applied")
	}
}

// A crash between the switch and the health check puts the last good set back
// at the next start.
func TestRecoverAfterInterruptedApply(t *testing.T) {
	e := newEnv(t)
	e.srv.serve(e.set(1, nil, []Source{src("alloy", "010-b.alloy", "b\n", 1)}))
	s := e.syncer()
	if _, err := e.once(s); err != nil {
		t.Fatal(err)
	}
	// Simulate the crash: new set live, last good beside it, state "applying".
	os.RemoveAll(lastGoodDir(e.al))
	os.Rename(e.al, lastGoodDir(e.al))
	os.MkdirAll(e.al, 0o755)
	os.WriteFile(filepath.Join(e.al, "010-b.alloy"), []byte("new\n"), 0o644)
	s.st.Collectors["alloy"] = CollectorState{State: StateApplying}
	s.st.save(e.cfg.StateDir)

	s = e.syncer()
	if err := s.recoverAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if readDir(t, e.al)["010-b.alloy"] != "b\n" {
		t.Fatalf("not restored: %v", readDir(t, e.al))
	}
	if s.st.Collectors["alloy"].State != StateFailed || s.st.State != StateFailed {
		t.Fatalf("%+v", s.st)
	}
}
