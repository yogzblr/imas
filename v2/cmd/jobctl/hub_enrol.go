package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	hubschema "github.com/yogzblr/imas/v2/schemas/hub"
)

func init() {
	register("enrol-token", "[-backend b.json] -tenant t -group g [-agent id] [-aud enrol.test] [-ttl 1h] [-max-uses 1] [-jti id]", enrolToken)
	register("hub-keys", "[-backend b.json]  (prints the offline public key to pin at install)", hubKeys)
}

type fingerprint struct {
	MachineID       string `json:"machine_id"`
	HardwareUUID    string `json:"hardware_uuid,omitempty"`
	CloudInstanceID string `json:"cloud_instance_id,omitempty"`
}

type enrolReq struct {
	id, tenant, group, agentID string
	bodyHash                   [32]byte
	csrPub                     ed25519.PublicKey
	x25519ID                   string
	level                      string
	fp                         fingerprint
	result                     json.RawMessage // nil until decided
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func randomID(n int) string { return b64url(random(n)) }

// ---- enrolment JWT (proposed, docs/agent-hub-api.md) ----

func signJWT(key ed25519.PrivateKey, claims map[string]any) (string, error) {
	hdr, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT"})
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	in := b64url(hdr) + "." + b64url(body)
	return in + "." + b64url(ed25519.Sign(key, []byte(in))), nil
}

type jwtClaims struct {
	Iss     string `json:"iss"`
	Aud     string `json:"aud"`
	Jti     string `json:"jti"`
	Iat     int64  `json:"iat"`
	Exp     int64  `json:"exp"`
	Tenant  string `json:"tenant"`
	Group   string `json:"group"`
	AgentID string `json:"agent_id"`
	MaxUses int    `json:"max_uses"`
}

func (h *hub) checkJWT(tok string) (jwtClaims, string, error) {
	var c jwtClaims
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return c, "unauthorized", errors.New("malformed token")
	}
	hdr, err1 := base64.RawURLEncoding.DecodeString(p[0])
	body, err2 := base64.RawURLEncoding.DecodeString(p[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(p[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return c, "unauthorized", errors.New("malformed token")
	}
	var hd struct{ Alg string }
	if json.Unmarshal(hdr, &hd) != nil || hd.Alg != "EdDSA" {
		return c, "unauthorized", errors.New("unsupported algorithm")
	}
	if !ed25519.Verify(h.enrolPub, []byte(p[0]+"."+p[1]), sig) {
		return c, "unauthorized", errors.New("bad token signature")
	}
	if err := hubschema.Validate("enrol-jwt-claims", body); err != nil {
		return c, "unauthorized", errors.New("bad claims")
	}
	json.Unmarshal(body, &c)
	now := h.now()
	if c.Exp <= now.Unix() {
		return c, "token_expired", errors.New("token expired")
	}
	if c.Iat > now.Unix()+60 {
		return c, "unauthorized", errors.New("token issued in the future")
	}
	if c.Aud != h.enrolHost {
		return c, "unauthorized", errors.New("wrong audience")
	}
	return c, "", nil
}

func enrolToken(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("enrol-token", flag.ContinueOnError)
	keys := fs.String("backend", "backend.json", "backend keys")
	tenant := fs.String("tenant", "", "tenant")
	group := fs.String("group", "", "group")
	agent := fs.String("agent", "", "agent id to assign (default: the hub picks)")
	aud := fs.String("aud", "enrol.test", "audience; serve-hub -aud must match")
	ttl := fs.Duration("ttl", time.Hour, "lifetime")
	uses := fs.Int("max-uses", 1, "how many enrolments the token allows")
	jti := fs.String("jti", "", "token id (default: random)")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	b, err := loadBackend(*keys)
	if err != nil {
		return err
	}
	if len(b.EnrolSeed) != ed25519.SeedSize {
		return errors.New("backend file has no enrol_seed; write a new one with 'jobctl init'")
	}
	if *tenant == "" || *group == "" {
		return errors.New("-tenant and -group are required")
	}
	if *jti == "" {
		*jti = randomID(12)
	}
	now := time.Now()
	claims := map[string]any{"iss": "jobctl", "aud": *aud, "jti": *jti, "iat": now.Unix(), "exp": now.Add(*ttl).Unix(),
		"tenant": *tenant, "group": *group, "max_uses": *uses}
	if *agent != "" {
		claims["agent_id"] = *agent
	}
	tok, err := signJWT(ed25519.NewKeyFromSeed(b.EnrolSeed), claims)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, tok)
	return err
}

func hubKeys(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("hub-keys", flag.ContinueOnError)
	keys := fs.String("backend", "backend.json", "backend keys")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	b, err := loadBackend(*keys)
	if err != nil {
		return err
	}
	if len(b.OfflineSeed) != ed25519.SeedSize {
		return errors.New("backend file has no offline_seed; write a new one with 'jobctl init'")
	}
	return json.NewEncoder(stdout).Encode(map[string]string{
		"offline_key_id": offlineKeyID,
		"offline_public": base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(b.OfflineSeed).Public().(ed25519.PublicKey)),
	})
}

// ---- certificates ----

const (
	x25519ProofLabel = "imas-x25519-proof-v1"
	continuityLabel  = "imas-continuity-v1"
)

func sha(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func continuityValue(prev, machineID string) string {
	return hex.EncodeToString(sha([]byte(continuityLabel + "\n" + prev + "\n" + machineID)))
}

func firstContinuity(requestID, machineID string) string {
	return hex.EncodeToString(sha([]byte(continuityLabel + "\n" + requestID + "\n" + machineID)))
}

// parseCSR checks the CSR signature and the key type and proof of the X25519 key.
func parseCSR(csrPEM string, x struct {
	KeyID, Public, Proof string
}) (*x509.CertificateRequest, ed25519.PublicKey, []byte, error) {
	blk, _ := pemDecode(csrPEM, "CERTIFICATE REQUEST")
	if blk == nil {
		return nil, nil, nil, errors.New("csr_pem is not a CSR")
	}
	csr, err := x509.ParseCertificateRequest(blk)
	if err != nil || csr.CheckSignature() != nil {
		return nil, nil, nil, errors.New("bad CSR")
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, nil, nil, errors.New("CSR key must be Ed25519")
	}
	xp, e1 := base64.StdEncoding.DecodeString(x.Public)
	proof, e2 := base64.StdEncoding.DecodeString(x.Proof)
	if e1 != nil || e2 != nil || len(xp) != 32 {
		return nil, nil, nil, errors.New("bad x25519 key")
	}
	if !ed25519.Verify(pub, append(append([]byte(x25519ProofLabel), xp...), sha(csr.Raw)...), proof) {
		return nil, nil, nil, errBadProof
	}
	return csr, pub, xp, nil
}

var errBadProof = errors.New("x25519 proof does not verify")

func (h *hub) issue(id identity, pub ed25519.PublicKey, td string) (certPEM string, notAfter time.Time, err error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return
	}
	now := h.now()
	notAfter = now.Add(h.certTTL)
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "agent"},
		URIs:      []*url.URL{{Scheme: "spiffe", Host: td, Path: fmt.Sprintf("/t/%s/g/%s/e/%s", id.tenant, id.group, id.id)}},
		NotBefore: now.Add(-time.Minute), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, h.ca, pub, h.caKey)
	if err != nil {
		return
	}
	return string(pemEncode("CERTIFICATE", der)), notAfter, nil
}

func (h *hub) issuedBody(id identity, req *enrolReq, certPEM string, notAfter time.Time, level, xid string) json.RawMessage {
	v, _ := json.Marshal(map[string]any{"result": "issued", "agent_id": id.id, "tenant": id.tenant, "group": id.group,
		"certificate_pem": certPEM, "ca_chain_pem": string(h.b.CACert), "not_after": notAfter.UTC().Format(time.RFC3339),
		"binding_level": level, "x25519_key_id": xid})
	return v
}

// ---- enrol host ----

func (h *hub) enrolMux() *http.ServeMux {
	mux := http.NewServeMux()
	const host = "enrol"
	h.route(mux, host, "POST /v1/enrol/nonce", false, 1<<10, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		n := randomID(16)
		exp := h.now().Add(10 * time.Minute)
		h.mu.Lock()
		h.nonces[n] = exp
		h.mu.Unlock()
		writeJSON2(w, 200, map[string]string{"nonce": n, "expires_at": exp.UTC().Format(time.RFC3339)})
	})
	h.route(mux, host, "POST /v1/enrol", false, 64<<10, h.enrol)
	h.route(mux, host, "GET /v1/enrol/{request_id}", false, 1<<10, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		h.mu.Lock()
		req := h.requests[r.PathValue("request_id")]
		var res json.RawMessage
		if req != nil {
			res = req.result
			if rec := h.agents[agentKey{req.tenant, req.agentID}]; rec != nil && rec.decommissoned {
				res = json.RawMessage(`{"result":"decommissioned"}`)
			}
		}
		h.mu.Unlock()
		if res == nil {
			apiError(w, 404, "not_found", "no result for this request")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(res)
	})
	h.route(mux, host, "POST /v1/renew-expired", false, 64<<10, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		h.renew(w, r, nil)
	})
	return mux
}

type enrolBody struct {
	RequestID    string      `json:"request_id"`
	JWT          string      `json:"enrolment_jwt"`
	Fingerprint  fingerprint `json:"fingerprint"`
	CSR          string      `json:"csr_pem"`
	X25519       xkey        `json:"x25519"`
	AgentVersion string      `json:"agent_version"`
	OS           string      `json:"os"`
	Binding      *struct {
		Nonce, Provider, Document, Signature string
	} `json:"binding"`
}

type xkey struct {
	KeyID  string `json:"key_id"`
	Public string `json:"public"`
	Proof  string `json:"proof"`
}

func (x xkey) plain() struct{ KeyID, Public, Proof string } {
	return struct{ KeyID, Public, Proof string }{x.KeyID, x.Public, x.Proof}
}

func (h *hub) enrol(w http.ResponseWriter, r *http.Request, _ *identity) {
	data, ok := readBody(w, r, "enrol-request")
	if !ok {
		return
	}
	var b enrolBody
	json.Unmarshal(data, &b)
	if err := checkRequestID(b.RequestID); err != nil {
		apiError(w, 400, "bad_request", err.Error())
		return
	}
	hash := sha256.Sum256(data)
	h.mu.Lock()
	if old := h.requests[b.RequestID]; old != nil {
		h.mu.Unlock()
		if old.bodyHash != hash {
			apiError(w, 409, "conflict", "request_id used with another body")
			return
		}
		writeJSON2(w, 202, map[string]string{"request_id": b.RequestID})
		return
	}
	h.mu.Unlock()
	c, code, err := h.checkJWT(b.JWT)
	if err != nil {
		apiError(w, 401, code, err.Error())
		return
	}
	_, pub, _, err := parseCSR(b.CSR, b.X25519.plain())
	if err != nil {
		code := "bad_request"
		if errors.Is(err, errBadProof) {
			code = "bad_proof"
		}
		apiError(w, 400, code, err.Error())
		return
	}
	level := "reported"
	h.mu.Lock()
	defer h.mu.Unlock()
	if b.Binding != nil {
		exp, known := h.nonces[b.Binding.Nonce]
		delete(h.nonces, b.Binding.Nonce)
		if !known || exp.Before(h.nowLocked()) {
			apiError(w, 400, "unknown_nonce", "nonce unknown, used or expired")
			return
		}
		if h.acceptBinding {
			level = "verified-fake" // FAKE: only the nonce was checked; never the same word as a real check
		}
	}
	uses := [2]string{c.Tenant, c.Jti}
	limit := c.MaxUses
	if limit == 0 {
		limit = 1
	}
	if h.jtiUses[uses] >= limit {
		apiError(w, 401, "token_used", "token used up")
		return
	}
	agentID := c.AgentID
	if agentID == "" {
		agentID = "a-" + hex.EncodeToString(random(8))
	}
	if h.agents[agentKey{c.Tenant, agentID}] != nil {
		apiError(w, 409, "conflict", "agent id already enrolled")
		return
	}
	h.jtiUses[uses]++
	req := &enrolReq{id: b.RequestID, tenant: c.Tenant, group: c.Group, agentID: agentID, bodyHash: hash,
		csrPub: pub, x25519ID: b.X25519.KeyID, level: level, fp: b.Fingerprint}
	h.requests[b.RequestID] = req
	// Reserve the id so that nobody else can take it while the request waits.
	h.agents[agentKey{c.Tenant, agentID}] = &agentRec{group: c.Group, level: level, requestID: b.RequestID, decommissoned: false}
	if h.auto {
		if err := h.issueFor(req); err != nil {
			apiError(w, 500, "unavailable", err.Error())
			return
		}
	}
	writeJSON2(w, 202, map[string]string{"request_id": b.RequestID})
}

// issueFor signs the certificate for a request and stores the result.
func (h *hub) issueFor(req *enrolReq) error {
	id := identity{tenant: req.tenant, group: req.group, id: req.agentID}
	certPEM, notAfter, err := h.issue(id, req.csrPub, h.b.TrustDomain)
	if err != nil {
		return err
	}
	rec := h.agents[agentKey{id.tenant, id.id}]
	fp := req.fp
	rec.fingerprint = &fp
	rec.contN, rec.contValue, rec.contKnown = 0, firstContinuity(req.id, fp.MachineID), true
	rec.certPub = req.csrPub
	req.result = h.issuedBody(id, req, certPEM, notAfter, req.level, req.x25519ID)
	return nil
}

// decide is the admin call for -enrol manual.
func (h *hub) decide(id string, data []byte) error {
	var d struct {
		Result string `json:"result"`
		Reason string `json:"reason"`
		Code   string `json:"code"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	req := h.requests[id]
	if req == nil || req.result != nil {
		return errors.New("no undecided request with this id")
	}
	switch d.Result {
	case "issued":
		return h.issueFor(req)
	case "refused":
		if d.Reason == "" {
			return errors.New("refused needs a reason")
		}
		req.result, _ = json.Marshal(map[string]string{"result": "refused", "reason": d.Reason, "code": d.Code})
		delete(h.agents, agentKey{req.tenant, req.agentID})
	case "decommissioned":
		req.result = json.RawMessage(`{"result":"decommissioned"}`)
	default:
		return errors.New("result is issued, refused or decommissioned")
	}
	return nil
}

// ---- renewal, decommission (agent host) ----

type renewBody struct {
	CSR       string `json:"csr_pem"`
	X25519    xkey   `json:"x25519"`
	TS        int64  `json:"ts"`
	CertPEM   string `json:"certificate_pem"`
	Signature string `json:"signature"`
}

const skew = 5 * time.Minute

// renew serves /v1/renew (id from the mTLS certificate) and /v1/renew-expired
// (id from the certificate in the body, which may have expired).
func (h *hub) renew(w http.ResponseWriter, r *http.Request, mtls *identity) {
	data, ok := readBody(w, r, "renew-request")
	if !ok {
		return
	}
	var b renewBody
	json.Unmarshal(data, &b)
	label := "renew"
	var id identity
	var cur ed25519.PublicKey
	now := h.now()
	if mtls != nil {
		id = *mtls
		cur = h.sigKey(r.TLS.PeerCertificates[0])
	} else {
		label = "renew-expired"
		der, _ := pemDecode(b.CertPEM, "CERTIFICATE")
		old, err := x509.ParseCertificate(der)
		if err != nil {
			apiError(w, 400, "bad_request", "certificate_pem is not a certificate")
			return
		}
		pool := x509.NewCertPool()
		pool.AddCert(h.ca)
		// Valid as of its last second; how long ago that was is checked below.
		if _, err := old.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: old.NotAfter.Add(-time.Second),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			apiError(w, 401, "unauthorized", "certificate does not chain to the CA")
			return
		}
		var got bool
		for _, u := range old.URIs {
			if i, ok := parseSPIFFE(u); ok {
				id, got = i, true
			}
		}
		k, isEd := old.PublicKey.(ed25519.PublicKey)
		if !got || !isEd {
			apiError(w, 400, "bad_request", "certificate has no agent identity or no Ed25519 key")
			return
		}
		cur = k
		if now.After(old.NotAfter.Add(h.grace)) {
			apiError(w, 403, "forbidden", "certificate expired too long ago")
			return
		}
	}
	h.mu.Lock()
	rec := h.agents[agentKey{id.tenant, id.id}]
	h.mu.Unlock()
	if rec == nil || rec.group != id.group {
		apiError(w, 403, "forbidden", "unknown agent")
		return
	}
	if rec.decommissoned {
		apiError(w, 403, "decommissioned", "agent is decommissioned")
		return
	}
	if d := now.Sub(time.Unix(b.TS, 0)); d > skew || d < -skew {
		apiError(w, 400, "bad_request", "ts is out of range")
		return
	}
	csr, pub, _, err := parseCSR(b.CSR, b.X25519.plain())
	if err != nil {
		code := "bad_request"
		if errors.Is(err, errBadProof) {
			code = "bad_proof"
		}
		apiError(w, 400, code, err.Error())
		return
	}
	sig, _ := base64.StdEncoding.DecodeString(b.Signature)
	msg := sha([]byte(fmt.Sprintf("%s\n%s\n%s\n%d\n%s", label, id.tenant, id.id, b.TS, hex.EncodeToString(sha(csr.Raw)))))
	if !ed25519.Verify(cur, msg, sig) {
		apiError(w, 401, "bad_signature", "request is not signed with the current key")
		return
	}
	certPEM, notAfter, err := h.issue(id, pub, h.b.TrustDomain)
	if err != nil {
		apiError(w, 500, "unavailable", err.Error())
		return
	}
	h.mu.Lock()
	rec.certPub = pub
	level := rec.level
	h.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Write(h.issuedBody(id, nil, certPEM, notAfter, level, b.X25519.KeyID))
}

func (h *hub) decommission(w http.ResponseWriter, r *http.Request, id *identity) {
	data, ok := readBody(w, r, "decommission-request")
	if !ok {
		return
	}
	var b struct {
		AgentID   string `json:"agent_id"`
		TS        int64  `json:"ts"`
		Signature string `json:"signature"`
	}
	json.Unmarshal(data, &b)
	if b.AgentID != id.id {
		apiError(w, 400, "identity_mismatch", "agent_id is not the certificate's")
		return
	}
	if d := h.now().Sub(time.Unix(b.TS, 0)); d > skew || d < -skew {
		apiError(w, 400, "bad_request", "ts is out of range")
		return
	}
	cur := h.sigKey(r.TLS.PeerCertificates[0])
	sig, _ := base64.StdEncoding.DecodeString(b.Signature)
	if !ed25519.Verify(cur, sha([]byte(fmt.Sprintf("decommission\n%s\n%s\n%d", id.tenant, b.AgentID, b.TS))), sig) {
		apiError(w, 401, "bad_signature", "bad signature")
		return
	}
	h.mu.Lock()
	h.agents[agentKey{id.tenant, id.id}].decommissoned = true
	h.mu.Unlock()
	w.WriteHeader(204)
}

// sigKey is the key that agent signatures (results, health, decommission,
// renewal) are checked against: the certificate's key when it is Ed25519. The
// certificates that 'jobctl init' writes are ECDSA, so for those the hub falls
// back to the agent's separate signing key from the backend file. This is a
// transition that exists only in the test hub.
func (h *hub) sigKey(c *x509.Certificate) ed25519.PublicKey {
	if k, ok := c.PublicKey.(ed25519.PublicKey); ok {
		return k
	}
	return ed25519.PublicKey(h.b.AgentSignPub)
}

// checkRequestID enforces the entropy rule of docs/agent-hub-api.md: at least
// 16 bytes (128 bits) in base64url, and not plainly patterned.
func checkRequestID(id string) error {
	raw, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || len(raw) < 16 {
		return errors.New("request_id is not at least 16 bytes of base64url")
	}
	distinct := map[byte]bool{}
	for i := 0; i < len(id); i++ {
		distinct[id[i]] = true
	}
	if len(distinct) < 12 {
		return errors.New("request_id does not look random")
	}
	return nil
}
