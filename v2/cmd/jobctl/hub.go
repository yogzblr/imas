package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	hubschema "github.com/yogzblr/imas/v2/schemas/hub"
)

// serve-hub is a local stand-in for the hub side of docs/agent-hub-api.md. It
// is a test tool: it keeps everything in memory, has an unauthenticated admin
// listener on loopback, and injects faults on request. It does not check
// anything a real hub would that needs a real cloud or a real gateway (see the
// document, "What the test hub fakes").
func init() {
	register("serve-hub", "[-backend b.json] [-agent-addr a] [-enrol-addr a] [-admin-addr a] [-set set.json] [-update update.json] [-job job.json]... [-fault spec]... [-cert-ttl d] [-enrol auto|manual] [-ready-file f] [-log f]", serveHubCmd)
}

// agentKey keys every per-agent table: a sprout id is unique per tenant only.
type agentKey struct{ tenant, id string }

type identity struct {
	tenant, group, id string
}

type agentRec struct {
	group         string
	fingerprint   *fingerprint
	contN         int64
	contValue     string
	contKnown     bool
	decommissoned bool
	requestID     string
	level         string
	certPub       ed25519.PublicKey
	health        json.RawMessage
	healthTS      int64
}

type hub struct {
	b        backend
	ca       *x509.Certificate
	caKey    crypto.Signer
	enrolPub ed25519.PublicKey
	offline  ed25519.PrivateKey

	certTTL, grace, lease time.Duration
	auto                  bool
	acceptBinding         bool
	setFile, updateFile   string
	enrolHost             string // expected JWT audience

	offset   atomic.Int64 // nanoseconds added to the real clock
	mu       sync.Mutex
	agents   map[agentKey]*agentRec
	requests map[string]*enrolReq
	jtiUses  map[[2]string]int
	nonces   map[string]time.Time
	jobs     map[jobKey]*jobRec
	results  []json.RawMessage
	pubs     []publication
	faults   []*fault
	keysets  map[string]json.RawMessage // name -> signed key set
	reqLog   []logLine
	logOut   *os.File
	routes   []string
}

type logLine struct {
	Time   string `json:"time"`
	Host   string `json:"host"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Agent  string `json:"agent,omitempty"`
	Fault  string `json:"fault,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type publication struct {
	Channel string          `json:"channel"`
	Data    json.RawMessage `json:"data"`
}

func (h *hub) now() time.Time { return time.Now().Add(time.Duration(h.offset.Load())) }

func (h *hub) nowLocked() time.Time { return h.now() }

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

func serveHubCmd(args []string, stdout io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return serveHub(ctx, args, stdout)
}

func loadSigner(pemData []byte) (crypto.Signer, error) {
	blk, _ := pem.Decode(pemData)
	if blk == nil {
		return nil, errors.New("no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("not a signing key")
	}
	return s, nil
}

func serveHub(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("serve-hub", flag.ContinueOnError)
	keys := fs.String("backend", "backend.json", "backend keys (written by jobctl init)")
	agentAddr := fs.String("agent-addr", "127.0.0.1:0", "agent.<site>: mTLS; port 0 picks a free one")
	enrolAddr := fs.String("enrol-addr", "127.0.0.1:0", "enrol.<site>: server TLS only")
	adminAddr := fs.String("admin-addr", "127.0.0.1:0", "test control API (plain HTTP, no authentication; keep it on loopback)")
	setFile := fs.String("set", "", "response body written by 'jobctl config' (read on every sync)")
	updateFile := fs.String("update", "", "update.v1 record written by 'jobctl update' (read on every poll)")
	certTTL := fs.Duration("cert-ttl", 7*24*time.Hour, "lifetime of issued certificates")
	grace := fs.Duration("grace", 30*24*time.Hour, "how long after expiry a certificate may renew on the enrol host")
	lease := fs.Duration("lease", 120*time.Second, "job lease length")
	enrolMode := fs.String("enrol", "auto", "auto: issue at once; manual: wait for POST /admin/enrol/{id}")
	accept := fs.Bool("accept-binding", false, "FAKE: treat a binding whose nonce is valid as verified without checking the cloud signature")
	unsafe := fs.Bool("unsafe-listen", false, "UNSAFE: allow -admin-addr on a non-loopback address; the admin API has no authentication and can queue jobs and move the clock")
	aud := fs.String("aud", "enrol.test", "audience an enrolment token must carry")
	ready := fs.String("ready-file", "", "write the listen addresses here as JSON once listening")
	logFile := fs.String("log", "", "append each request as a JSON line to this file")
	var jobFiles, faultSpecs stringList
	fs.Var(&jobFiles, "job", "a job.v1 record to queue (repeatable)")
	fs.Var(&faultSpecs, "fault", "route=kind[:arg][,times=n] (repeatable); see docs/agent-hub-api.md")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	b, err := loadBackend(*keys)
	if err != nil {
		return err
	}
	if len(b.EnrolSeed) != ed25519.SeedSize || len(b.OfflineSeed) != ed25519.SeedSize {
		return errors.New("serve-hub: backend file has no enrol_seed or offline_seed; write a new one with 'jobctl init'")
	}
	h := &hub{
		b: b, certTTL: *certTTL, grace: *grace, lease: *lease, auto: *enrolMode == "auto", acceptBinding: *accept,
		setFile: *setFile, updateFile: *updateFile, enrolHost: *aud,
		agents: map[agentKey]*agentRec{}, requests: map[string]*enrolReq{}, jtiUses: map[[2]string]int{},
		nonces: map[string]time.Time{}, jobs: map[jobKey]*jobRec{}, keysets: map[string]json.RawMessage{},
		enrolPub: ed25519.NewKeyFromSeed(b.EnrolSeed).Public().(ed25519.PublicKey),
		offline:  ed25519.NewKeyFromSeed(b.OfflineSeed),
	}
	if *enrolMode != "auto" && *enrolMode != "manual" {
		return errors.New("-enrol is auto or manual")
	}
	blk, _ := pem.Decode(b.CACert)
	if blk == nil {
		return errors.New("serve-hub: no CA certificate")
	}
	if h.ca, err = x509.ParseCertificate(blk.Bytes); err != nil {
		return err
	}
	if h.caKey, err = loadSigner(b.CAKey); err != nil {
		return err
	}
	h.agents[agentKey{b.Tenant, b.AgentID}] = &agentRec{group: b.Group, level: "reported"}
	if err := h.initKeySets(); err != nil {
		return err
	}
	for _, f := range jobFiles {
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if err := h.addJob(data, true); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
	}
	for _, spec := range faultSpecs {
		f, err := parseFault(spec)
		if err != nil {
			return err
		}
		h.faults = append(h.faults, f)
	}
	if *logFile != "" {
		if h.logOut, err = os.OpenFile(*logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err != nil {
			return err
		}
		defer h.logOut.Close()
	}

	pair, err := tls.LoadX509KeyPair(dirOf(*keys, "server.crt"), dirOf(*keys, "server.key"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(h.ca)
	// Certificate validity is judged by the hub's clock, which a test can move.
	agentTLS := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, Time: h.now}
	enrolTLS := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, Time: h.now}

	if !*unsafe {
		if err := loopbackOnly(*adminAddr); err != nil {
			return err
		}
	}
	ln := func(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }
	la, err := ln(*agentAddr)
	if err != nil {
		return err
	}
	le, err := ln(*enrolAddr)
	if err != nil {
		return err
	}
	ld, err := ln(*adminAddr)
	if err != nil {
		return err
	}
	addrs := map[string]string{"agent": la.Addr().String(), "enrol": le.Addr().String(), "admin": ld.Addr().String()}
	line, _ := json.Marshal(addrs)
	fmt.Fprintf(stdout, "%s\n", line)
	if *ready != "" {
		if err := os.WriteFile(*ready, line, 0o600); err != nil {
			return err
		}
	}
	mk := func(handler http.Handler, cfg *tls.Config) *http.Server {
		return &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, TLSConfig: cfg}
	}
	servers := []*http.Server{mk(h.agentMux(), agentTLS), mk(h.enrolMux(), enrolTLS), mk(loopbackHosts(h.adminMux()), nil)}
	errc := make(chan error, 3)
	for i, l := range []net.Listener{la, le, ld} {
		go func() {
			if i == 2 {
				errc <- servers[i].Serve(l)
			} else {
				errc <- servers[i].ServeTLS(l, "", "")
			}
		}()
	}
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		s.Shutdown(sc)
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

func dirOf(backendPath, name string) string {
	return strings.TrimSuffix(backendPath, baseName(backendPath)) + name
}

func baseName(p string) string {
	i := strings.LastIndexAny(p, `/\`)
	return p[i+1:]
}

// ---- requests, identity, faults ----

type ctxKey struct{}

// handler gets the agent identity (nil on the enrol host).
type handler func(w http.ResponseWriter, r *http.Request, id *identity)

// codeMessage is the only text a client ever gets; the detail of a refusal is
// kept in the hub's log (logLine.Detail), so that an error never echoes input.
var codeMessage = map[string]string{
	"bad_request": "the request is not valid", "identity_mismatch": "the request names another agent",
	"unauthorized": "not authorised", "forbidden": "not allowed", "decommissioned": "agent is decommissioned",
	"not_found": "not found", "gone": "no longer available", "conflict": "conflicts with an earlier request",
	"payload_too_large": "request too large", "rate_limited": "too many requests", "unavailable": "try again later",
	"token_used": "token already used", "token_expired": "token expired",
	"fingerprint_mismatch": "fingerprint differs", "continuity_mismatch": "continuity value differs",
	"lease_lost": "lease lost", "result_conflict": "a final result is already stored",
	"bad_signature": "signature does not verify", "bad_proof": "proof does not verify",
	"unknown_nonce": "nonce unknown, used or expired", "stale_message": "message is older than one already accepted",
}

// apiError answers with the standard message for code. detail is for the log.
func apiError(w http.ResponseWriter, status int, code, detail string) {
	if b, ok := w.(*buffer); ok {
		b.detail = detail
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": codeMessage[code]}})
}

func writeJSON2(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func parseSPIFFE(u *url.URL) (identity, bool) {
	if u.Scheme != "spiffe" {
		return identity{}, false
	}
	p := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(p) != 6 || p[0] != "t" || p[2] != "g" || p[4] != "e" || p[1] == "" || p[3] == "" || p[5] == "" {
		return identity{}, false
	}
	return identity{tenant: p[1], group: p[3], id: p[5]}, true
}

// buffer collects a response so that faults can change it.
type buffer struct {
	hdr    http.Header
	status int
	detail string
	body   bytes.Buffer
}

func (b *buffer) Header() http.Header { return b.hdr }
func (b *buffer) WriteHeader(s int) {
	if b.status == 0 {
		b.status = s
	}
}
func (b *buffer) Write(p []byte) (int, error) { b.WriteHeader(200); return b.body.Write(p) }

// route wraps a handler: identity from the certificate, request size cap,
// faults, logging. Pattern is "METHOD /path" as the mux sees it.
func (h *hub) route(mux *http.ServeMux, host, pattern string, needID bool, maxBody int64, fn handler) {
	h.routes = append(h.routes, host+" "+pattern)
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		var id *identity
		agent := ""
		if needID {
			if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
				apiError(w, 401, "unauthorized", "no client certificate")
				return
			}
			for _, u := range r.TLS.PeerCertificates[0].URIs {
				if i, ok := parseSPIFFE(u); ok {
					id = &i
				}
			}
			if id == nil {
				apiError(w, 403, "forbidden", "no agent identity in the certificate")
				return
			}
			agent = id.tenant + "/" + id.id
			h.mu.Lock()
			rec := h.agents[agentKey{id.tenant, id.id}]
			h.mu.Unlock()
			switch {
			case rec == nil || rec.group != id.group:
				apiError(w, 403, "forbidden", "unknown agent")
				return
			case rec.decommissoned && pattern != "POST /v1/decommission":
				apiError(w, 403, "decommissioned", "agent is decommissioned")
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		fl := h.takeFaults(pattern)
		applied := ""
		for _, f := range fl {
			applied += f.Kind + ";"
		}
		out := &buffer{hdr: http.Header{}}
		defer func() {
			h.record(logLine{Time: time.Now().UTC().Format(time.RFC3339Nano), Host: host, Method: r.Method, Path: r.URL.Path, Status: out.status, Agent: agent, Fault: applied, Detail: out.detail})
		}()
		for _, f := range fl { // faults that act before the handler
			switch f.Kind {
			case "delay":
				time.Sleep(time.Duration(f.DelayMS) * time.Millisecond)
			case "status":
				if f.RetryAfterS > 0 {
					w.Header().Set("Retry-After", fmt.Sprint(f.RetryAfterS))
				}
				out.status = f.Status
				apiError(w, f.Status, "unavailable", "injected fault")
				return
			case "drop":
				out.status = -1
				dropConn(w)
				return
			}
		}
		fn(out, r, id)
		if out.status == 0 {
			out.status = 200
		}
		body := out.body.Bytes()
		for _, f := range fl { // faults that change the response
			switch f.Kind {
			case "drop-after":
				out.status = -1
				dropConn(w)
				return
			case "garbage":
				body = []byte("{not json")
				out.status = 200
			case "truncate":
				body = body[:len(body)/2]
				w.Header().Set("Content-Length", fmt.Sprint(out.body.Len())) // the server closes a connection that got less
			case "oversize":
				body = append(bytes.Repeat([]byte(" "), 40<<20), body...)
			case "tamper":
				body = tamper(body)
			}
		}
		for k, v := range out.hdr {
			w.Header()[k] = v
		}
		if out.status != 204 && w.Header().Get("Content-Length") == "" {
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		}
		w.WriteHeader(out.status)
		w.Write(body)
	})
}

func hasKind(fl []*fault, k string) bool {
	for _, f := range fl {
		if f.Kind == k {
			return true
		}
	}
	return false
}

func dropConn(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if c, _, err := hj.Hijack(); err == nil {
			c.Close()
		}
	}
}

// tamper flips the first byte of the first base64 "signature" value it finds.
// A body without one is returned unchanged.
func tamper(body []byte) []byte {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return body
	}
	var walk func(any) bool
	walk = func(n any) bool {
		switch t := n.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				x := t[k]
				if s, ok := x.(string); ok && k == "signature" && len(s) > 4 {
					c := byte('A')
					if s[0] == 'A' {
						c = 'B'
					}
					t[k] = string(c) + s[1:]
					return true
				}
				if walk(x) {
					return true
				}
			}
		case []any:
			for _, x := range t {
				if walk(x) {
					return true
				}
			}
		}
		return false
	}
	if !walk(v) {
		return body
	}
	out, _ := json.Marshal(v)
	return out
}

func (h *hub) record(l logLine) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reqLog = append(h.reqLog, l)
	if h.logOut != nil {
		line, _ := json.Marshal(l)
		h.logOut.Write(append(line, '\n'))
	}
}

// readBody reads a JSON request and checks it against its schema.
func readBody(w http.ResponseWriter, r *http.Request, schema string) ([]byte, bool) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			apiError(w, 413, "payload_too_large", "request too large")
		} else {
			apiError(w, 400, "bad_request", "cannot read body")
		}
		return nil, false
	}
	if schema != "" {
		if err := hubschema.Validate(schema, data); err != nil {
			apiError(w, 400, "bad_request", err.Error())
			return nil, false
		}
	}
	return data, true
}

// loopbackOnly refuses a listen address that is not a loopback IP. A name is
// refused too: it could resolve to anything.
func loopbackOnly(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("serve-hub: -admin-addr %q is not a loopback address; the admin API has no authentication (-unsafe-listen overrides this, and is unsafe)", addr)
	}
	return nil
}

// loopbackHosts answers 403 to a request whose Host header is not a loopback
// address or "localhost", which is what a browser tricked by DNS rebinding sends.
func loopbackHosts(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
