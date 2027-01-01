package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"time"

	"encoding/pem"

	"github.com/yogzblr/imas/v2/internal/canon"
	"github.com/yogzblr/imas/v2/internal/configsync"
	"github.com/yogzblr/imas/v2/internal/envelope"
	hubschema "github.com/yogzblr/imas/v2/schemas/hub"
)

func pemDecode(s, typ string) ([]byte, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil || blk.Type != typ {
		return nil, errors.New("not a " + typ)
	}
	return blk.Bytes, nil
}

func pemEncode(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

const offlineKeyID = "offline-test"

// ---- key sets ----

type keyEntry struct {
	KeyID    string `json:"key_id"`
	Public   []byte `json:"public"`
	NotAfter string `json:"not_after,omitempty"`
}

func (h *hub) signKeySet(name string, version int64, keys []keyEntry) (json.RawMessage, error) {
	ks := make([]any, len(keys))
	for i, k := range keys {
		m := map[string]any{"key_id": k.KeyID, "public": base64.StdEncoding.EncodeToString(k.Public)}
		if k.NotAfter != "" {
			m["not_after"] = k.NotAfter
		}
		ks[i] = m
	}
	msg, err := canon.Marshal(map[string]any{"name": name, "version": version, "keys": ks, "signed_by": offlineKeyID})
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"version": version, "keys": keys, "signed_by": offlineKeyID,
		"signature": ed25519.Sign(h.offline, msg)})
}

func (h *hub) initKeySets() error {
	pub := func(seed []byte) []byte { return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey) }
	for name, k := range map[string]keyEntry{
		"config":  {KeyID: configKeyID, Public: pub(h.b.ConfigSeed)},
		"release": {KeyID: releaseKeyID, Public: pub(h.b.ReleaseSeed)},
		"job":     {KeyID: jobKeyID, Public: pub(h.b.SignSeed)},
	} {
		raw, err := h.signKeySet(name, 1, []keyEntry{k})
		if err != nil {
			return err
		}
		h.keysets[name] = raw
	}
	return nil
}

// setKeySet installs a new key set version (admin).
func (h *hub) setKeySet(data []byte) error {
	var d struct {
		Name    string     `json:"name"`
		Version int64      `json:"version"`
		Keys    []keyEntry `json:"keys"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return err
	}
	if d.Name != "config" && d.Name != "release" && d.Name != "job" || d.Version < 1 || len(d.Keys) == 0 {
		return errors.New("want name config|release|job, version >= 1 and keys")
	}
	raw, err := h.signKeySet(d.Name, d.Version, d.Keys)
	if err != nil {
		return err
	}
	h.mu.Lock()
	h.keysets[d.Name] = raw
	h.mu.Unlock()
	return nil
}

// ---- jobs ----

type jobKey struct {
	tenant, agent, job string
	attempt            int
}

type jobRec struct {
	raw        []byte
	lane       string
	exp        time.Time
	leaseUntil time.Time
	result     []byte // final result, once accepted
}

func jobChannel(tenant, agent string) string { return "job:" + tenant + ":" + agent }

func (h *hub) publish(channel string, data json.RawMessage) {
	h.mu.Lock()
	h.pubs = append(h.pubs, publication{Channel: channel, Data: data})
	h.mu.Unlock()
}

func (h *hub) addJob(raw []byte, notify bool) error {
	if err := hubschema.Validate("job.v1", raw); err != nil {
		return err
	}
	var j envelope.Job
	if err := json.Unmarshal(raw, &j); err != nil {
		return err
	}
	k := jobKey{j.Tenant, j.AgentID, j.JobID, j.Attempt}
	h.mu.Lock()
	if _, dup := h.jobs[k]; dup {
		h.mu.Unlock()
		return errors.New("job and attempt already queued")
	}
	h.jobs[k] = &jobRec{raw: raw, lane: j.Lane, exp: j.Expires}
	h.mu.Unlock()
	if notify {
		data, _ := json.Marshal(map[string]string{"job_id": j.JobID})
		h.publish(jobChannel(j.Tenant, j.AgentID), data)
	}
	return nil
}

func (h *hub) jobFor(id *identity, jobID, attempt string) (*jobRec, jobKey, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := -1
	if attempt != "latest" {
		v, err := strconv.Atoi(attempt)
		if err != nil || v < 0 {
			return nil, jobKey{}, false
		}
		n = v
	}
	var best jobKey
	var rec *jobRec
	for k, r := range h.jobs {
		if k.tenant == id.tenant && k.agent == id.id && k.job == jobID && (n < 0 || k.attempt == n) {
			if rec == nil || k.attempt > best.attempt {
				best, rec = k, r
			}
		}
	}
	return rec, best, rec != nil
}

// superseded reports whether the backend has queued a later attempt of the
// same job for the same agent. The caller holds mu.
func (h *hub) superseded(k jobKey) bool {
	for o := range h.jobs {
		if o.tenant == k.tenant && o.agent == k.agent && o.job == k.job && o.attempt > k.attempt {
			return true
		}
	}
	return false
}

func (h *hub) agentMux() *http.ServeMux {
	mux := http.NewServeMux()
	const host = "agent"
	h.route(mux, host, "POST /v1/renew", true, 64<<10, func(w http.ResponseWriter, r *http.Request, id *identity) { h.renew(w, r, id) })
	h.route(mux, host, "POST /v1/decommission", true, 4<<10, h.decommission)

	h.route(mux, host, "GET /v1/jobs/pending", true, 1<<10, func(w http.ResponseWriter, r *http.Request, id *identity) {
		type ref struct {
			JobID   string `json:"job_id"`
			Attempt int    `json:"attempt"`
		}
		out := map[string][]ref{"executor": {}, "control": {}}
		h.mu.Lock()
		now := h.nowLocked()
		var keys []jobKey
		for k, r := range h.jobs {
			if k.tenant == id.tenant && k.agent == id.id && r.result == nil && r.exp.After(now) && !h.superseded(k) {
				keys = append(keys, k)
			}
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].job != keys[j].job {
				return keys[i].job < keys[j].job
			}
			return keys[i].attempt < keys[j].attempt
		})
		for _, k := range keys {
			l := h.jobs[k].lane
			out[l] = append(out[l], ref{k.job, k.attempt})
		}
		h.mu.Unlock()
		writeJSON2(w, 200, out)
	})
	h.route(mux, host, "GET /v1/jobs/{job_id}/{attempt}", true, 1<<10, func(w http.ResponseWriter, r *http.Request, id *identity) {
		rec, _, ok := h.jobFor(id, r.PathValue("job_id"), r.PathValue("attempt"))
		if !ok {
			apiError(w, 404, "not_found", "no such job")
			return
		}
		if !rec.exp.After(h.now()) {
			apiError(w, 410, "gone", "job has expired")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(rec.raw)
	})
	h.route(mux, host, "POST /v1/jobs/{job_id}/{attempt}/lease", true, 1<<10, func(w http.ResponseWriter, r *http.Request, id *identity) {
		rec, key, ok := h.jobFor(id, r.PathValue("job_id"), r.PathValue("attempt"))
		if !ok {
			apiError(w, 404, "not_found", "no such job")
			return
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if rec.result != nil || h.superseded(key) {
			apiError(w, 409, "lease_lost", "job has a final result or a later attempt")
			return
		}
		rec.leaseUntil = h.nowLocked().Add(h.lease)
		writeJSON2(w, 200, map[string]string{"lease_expires_at": rec.leaseUntil.UTC().Format(time.RFC3339)})
	})
	h.route(mux, host, "POST /v1/jobs/{job_id}/{attempt}/result", true, envelope.MaxRecord, h.postResult)

	h.route(mux, host, "GET /v1/agent/desired-version", true, 1<<10, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if h.updateFile == "" {
			w.WriteHeader(204)
			return
		}
		data, err := os.ReadFile(h.updateFile)
		if err != nil || hubschema.Validate("update-manifest.v1", data) != nil {
			apiError(w, 500, "unavailable", "no usable update record")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
	})
	h.route(mux, host, "POST /v1/agent/sync", true, 1<<20, h.sync)
	h.route(mux, host, "POST /v1/agent/health", true, 16384, h.health)
	return mux
}

func (h *hub) postResult(w http.ResponseWriter, r *http.Request, id *identity) {
	data, ok := readBody(w, r, "job-result.v1")
	if !ok {
		return
	}
	rec, k, found := h.jobFor(id, r.PathValue("job_id"), r.PathValue("attempt"))
	if !found {
		apiError(w, 404, "not_found", "no such job")
		return
	}
	res, _, err := envelope.OpenResult(data, h.sigKey(r.TLS.PeerCertificates[0]), h.b.ResultPrivate)
	if err != nil {
		apiError(w, 400, "bad_signature", "result does not verify")
		return
	}
	if res.JobID != k.job || res.Attempt != k.attempt || res.AgentID != id.id || res.Tenant != id.tenant {
		apiError(w, 400, "identity_mismatch", "result is for another job or agent")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if rec.result != nil {
		// A final result is stored: the same record again is fine, anything
		// else (another final result, or a "started") is not.
		if res.Status != "started" && string(rec.result) == string(data) {
			w.WriteHeader(204)
		} else {
			apiError(w, 409, "result_conflict", "a final result is already stored")
		}
		return
	}
	// The holder of a lapsed lease, replaced by a later attempt, loses.
	if h.superseded(k) && !rec.leaseUntil.After(h.nowLocked()) {
		apiError(w, 409, "lease_lost", "lease lapsed and a later attempt exists")
		return
	}
	h.results = append(h.results, json.RawMessage(data))
	if res.Status == "started" {
		w.WriteHeader(204)
		return
	}
	rec.result = data
	w.WriteHeader(204)
}

// ---- sync and health ----

type syncBody struct {
	AgentID        string           `json:"agent_id"`
	Hash           string           `json:"hash"`
	KeySetVersions map[string]int64 `json:"key_set_versions"`
	Fingerprint    *fingerprint     `json:"fingerprint"`
	Continuity     *struct {
		N     int64  `json:"n"`
		Value string `json:"value"`
	} `json:"continuity"`
}

func (h *hub) sync(w http.ResponseWriter, r *http.Request, id *identity) {
	data, ok := readBody(w, r, "sync-request")
	if !ok {
		return
	}
	var req syncBody
	json.Unmarshal(data, &req)
	if req.AgentID != id.id {
		apiError(w, 400, "identity_mismatch", "agent_id is not the certificate's")
		return
	}
	h.mu.Lock()
	rec := h.agents[agentKey{id.tenant, id.id}]
	if req.Fingerprint != nil {
		if rec.fingerprint == nil {
			fp := *req.Fingerprint
			rec.fingerprint = &fp // first sight: trust on first use (agents not enrolled through this hub)
		} else if *rec.fingerprint != *req.Fingerprint {
			h.mu.Unlock()
			apiError(w, 409, "fingerprint_mismatch", "fingerprint differs from enrolment")
			return
		}
	}
	if c := req.Continuity; c != nil && rec.fingerprint != nil {
		switch {
		case !rec.contKnown:
			rec.contN, rec.contValue, rec.contKnown = c.N, c.Value, true
		case c.N == rec.contN && c.Value == rec.contValue:
		case c.N == rec.contN+1 && c.Value == continuityValue(rec.contValue, rec.fingerprint.MachineID):
			rec.contN, rec.contValue = c.N, c.Value
		default:
			h.mu.Unlock()
			apiError(w, 409, "continuity_mismatch", "continuity value does not follow the last one")
			return
		}
	}
	newer := map[string]json.RawMessage{}
	for name, raw := range h.keysets {
		var v struct{ Version int64 }
		json.Unmarshal(raw, &v)
		if v.Version > req.KeySetVersions[name] {
			newer[name] = raw
		}
	}
	h.mu.Unlock()

	resp := map[string]any{"server_time": h.now().UTC().Format(time.RFC3339)}
	if h.setFile == "" {
		resp["hash"] = configsync.SetHash(nil)
		resp["manifests"], resp["files"] = []any{}, []any{}
	} else {
		raw, err := os.ReadFile(h.setFile)
		var set map[string]any
		if err == nil {
			err = json.Unmarshal(raw, &set)
		}
		if err != nil {
			apiError(w, 500, "unavailable", "no set")
			return
		}
		for k, v := range set {
			resp[k] = v
		}
	}
	hash, _ := resp["hash"].(string)
	if hash == req.Hash {
		delete(resp, "manifests")
		delete(resp, "files")
		if len(newer) == 0 {
			w.WriteHeader(204)
			return
		}
	}
	if len(newer) > 0 {
		resp["key_sets"] = newer
	}
	writeJSON2(w, 200, resp)
}

func (h *hub) health(w http.ResponseWriter, r *http.Request, id *identity) {
	data, ok := readBody(w, r, "health-request")
	if !ok {
		return
	}
	doc, err := canon.Parse(data)
	if err != nil {
		apiError(w, 400, "bad_request", "not canonicalisable JSON")
		return
	}
	if doc["agent_id"] != id.id {
		apiError(w, 400, "identity_mismatch", "agent_id is not the certificate's")
		return
	}
	sig, _ := base64.StdEncoding.DecodeString(fmt.Sprint(doc["signature"]))
	delete(doc, "signature")
	msg, err := canon.Marshal(doc)
	if err != nil || !ed25519.Verify(h.sigKey(r.TLS.PeerCertificates[0]), msg, sig) {
		apiError(w, 401, "bad_signature", "health message does not verify")
		return
	}
	var ts struct{ TS int64 }
	json.Unmarshal(data, &ts)
	facts, _ := canon.Marshal(doc["facts"])
	if sum := sha256.Sum256(facts); hex.EncodeToString(sum[:]) != doc["facts_hash"] {
		apiError(w, 400, "bad_request", "facts_hash is not SHA-256 of the canonical facts")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	rec := h.agents[agentKey{id.tenant, id.id}]
	if ts.TS <= rec.healthTS {
		apiError(w, 409, "stale_message", "ts is not newer than the last accepted health message")
		return
	}
	rec.healthTS, rec.health = ts.TS, data
	w.WriteHeader(204)
}
