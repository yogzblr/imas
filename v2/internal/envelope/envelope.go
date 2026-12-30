// Package envelope implements job.v1 and job-result.v1 (contract version 1.10,
// sections 13.4 and 13.7): Ed25519 signatures over canonical JSON and HPKE
// sealing (X25519, HKDF-SHA256, AES-128-GCM).
package envelope

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/yogzblr/imas/v2/internal/canon"
)

// MaxRecord is the largest serialized job or result (decision 122).
const MaxRecord = 5_000_000

// Sealed is an HPKE ciphertext and the id of the key it is sealed to.
type Sealed struct {
	Alg        string `json:"alg"`
	KeyID      string `json:"key_id"`
	Enc        []byte `json:"enc"`
	Ciphertext []byte `json:"ciphertext"`
}

type PublicKey struct {
	KeyID  string `json:"key_id"`
	Public []byte `json:"public"`
}

type Target struct {
	JobID   string `json:"job_id"`
	Attempt int    `json:"attempt"`
}

type Limits struct {
	TimeoutSeconds int `json:"timeout_seconds"`
}

type Policy struct {
	RunAs *string `json:"run_as"`
}

// Job is job.v1.
type Job struct {
	JobID           string    `json:"job_id"`
	Attempt         int       `json:"attempt"`
	Lane            string    `json:"lane"`
	Type            string    `json:"type"`
	EnvelopeVersion int       `json:"envelope_version"`
	Tenant          string    `json:"tenant"`
	AgentID         string    `json:"agent_id"`
	Target          *Target   `json:"target"`
	Payload         Sealed    `json:"payload"`
	ResultKey       PublicKey `json:"result_key"`
	Limits          Limits    `json:"limits"`
	Policy          Policy    `json:"policy"`
	NotBefore       time.Time `json:"nbf"`
	Expires         time.Time `json:"exp"`
	KeyID           string    `json:"key_id"`
	Signature       []byte    `json:"signature,omitempty"`
	Version         int       `json:"version"`
}

// Result is job-result.v1.
type Result struct {
	JobID        string    `json:"job_id"`
	Attempt      int       `json:"attempt"`
	Tenant       string    `json:"tenant"`
	AgentID      string    `json:"agent_id"`
	Type         string    `json:"type"`
	Status       string    `json:"status"`
	Reason       *string   `json:"reason"`
	ExitCode     int       `json:"exit_code"`
	StartedAt    time.Time `json:"started_at"`
	FinishedAt   time.Time `json:"finished_at"`
	Truncated    bool      `json:"truncated"`
	Sealed       Sealed    `json:"sealed"`
	SealedSHA256 string    `json:"sealed_sha256"`
	Signature    []byte    `json:"signature,omitempty"`
	Version      int       `json:"version"`
}

const alg = "HPKE"

// aad binds a ciphertext to its record. The contract names the four fields but
// not their encoding; canonical JSON is this implementation's choice.
func aad(jobID string, attempt int, agentID, tenant string) ([]byte, error) {
	return canon.Marshal(map[string]any{
		"job_id": jobID, "attempt": attempt, "agent_id": agentID, "tenant": tenant,
	})
}

func seal(keyID string, public, ad, plaintext []byte) (Sealed, error) {
	ek, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		return Sealed{}, err
	}
	pk, err := hpke.NewDHKEMPublicKey(ek)
	if err != nil {
		return Sealed{}, err
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES128GCM(), nil)
	if err != nil {
		return Sealed{}, err
	}
	ct, err := sender.Seal(ad, plaintext)
	if err != nil {
		return Sealed{}, err
	}
	return Sealed{Alg: alg, KeyID: keyID, Enc: enc, Ciphertext: ct}, nil
}

func open(s Sealed, private, ad []byte) ([]byte, error) {
	if s.Alg != alg {
		return nil, fmt.Errorf("unsupported algorithm %q", s.Alg)
	}
	ek, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	sk, err := hpke.NewDHKEMPrivateKey(ek)
	if err != nil {
		return nil, err
	}
	r, err := hpke.NewRecipient(s.Enc, sk, hpke.HKDFSHA256(), hpke.AES128GCM(), nil)
	if err != nil {
		return nil, err
	}
	return r.Open(ad, s.Ciphertext)
}

// SealJob seals payload into j and signs it.
func SealJob(j Job, encKeyID string, encPublic, payload []byte, signer ed25519.PrivateKey) ([]byte, error) {
	ad, err := aad(j.JobID, j.Attempt, j.AgentID, j.Tenant)
	if err != nil {
		return nil, err
	}
	if j.Payload, err = seal(encKeyID, encPublic, ad, payload); err != nil {
		return nil, err
	}
	j.Signature = nil
	msg, err := canon.Marshal(j)
	if err != nil {
		return nil, err
	}
	j.Signature = ed25519.Sign(signer, msg)
	out, err := json.Marshal(j)
	if err == nil && len(out) > MaxRecord {
		err = errors.New("job record is over the size limit")
	}
	return out, err
}

// VerifyJob checks the signature over every field of the record except
// "signature", including fields this version does not know, and then decodes
// it. keys maps key_id to public key. Nothing in data is used before the
// signature has been checked.
func VerifyJob(data []byte, keys map[string][]byte) (Job, error) {
	var j Job
	if len(data) > MaxRecord {
		return j, errors.New("job record is over the size limit")
	}
	m, err := canon.Parse(data)
	if err != nil {
		return j, err
	}
	keyID, _ := m["key_id"].(string)
	pub, ok := keys[keyID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return j, fmt.Errorf("unknown signing key %q", keyID)
	}
	var sig struct {
		Signature []byte `json:"signature"`
	}
	if err := json.Unmarshal(data, &sig); err != nil {
		return j, err
	}
	delete(m, "signature")
	// encoding/json matches field names without regard to case, so decode
	// from the signed map and refuse look-alike keys such as "Policy".
	for k := range m {
		if k != lower(k) {
			return j, fmt.Errorf("unexpected key %q", k)
		}
	}
	msg, err := canon.Marshal(m)
	if err != nil {
		return j, err
	}
	if !ed25519.Verify(pub, msg, sig.Signature) {
		return j, errors.New("bad signature")
	}
	err = json.Unmarshal(msg, &j)
	return j, err
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// OpenPayload decrypts the payload of a verified job.
func OpenPayload(j Job, private []byte) ([]byte, error) {
	ad, err := aad(j.JobID, j.Attempt, j.AgentID, j.Tenant)
	if err != nil {
		return nil, err
	}
	return open(j.Payload, private, ad)
}

func sealedHash(s Sealed) string {
	h := sha256.New()
	h.Write(s.Enc)
	h.Write(s.Ciphertext)
	return hex.EncodeToString(h.Sum(nil))
}

// signedFields is what section 13.4 says the agent signs.
func signedFields(r Result) ([]byte, error) {
	return canon.Marshal(map[string]any{
		"job_id": r.JobID, "attempt": r.Attempt, "tenant": r.Tenant, "agent_id": r.AgentID,
		"type": r.Type, "status": r.Status, "reason": r.Reason, "exit_code": r.ExitCode,
		"started_at": r.StartedAt, "finished_at": r.FinishedAt, "truncated": r.Truncated,
		"sealed_sha256": r.SealedSHA256,
	})
}

// SealResult seals body to the job's result key and signs the record.
func SealResult(r Result, key PublicKey, body []byte, signer ed25519.PrivateKey) ([]byte, error) {
	ad, err := aad(r.JobID, r.Attempt, r.AgentID, r.Tenant)
	if err != nil {
		return nil, err
	}
	if r.Sealed, err = seal(key.KeyID, key.Public, ad, body); err != nil {
		return nil, err
	}
	r.SealedSHA256 = sealedHash(r.Sealed)
	msg, err := signedFields(r)
	if err != nil {
		return nil, err
	}
	r.Signature = ed25519.Sign(signer, msg)
	out, err := json.Marshal(r)
	if err == nil && len(out) > MaxRecord {
		err = errors.New("result record is over the size limit")
	}
	return out, err
}

// strictResult refuses a record that is not exactly what r was decoded from: a
// key twice, one that is not a field, or one spelt in another case. Another
// reader of the same bytes could take such a record to say something else.
func strictResult(data []byte, r Result) error {
	if len(data) > MaxRecord {
		return errors.New("result record is over the size limit")
	}
	got, err := canon.Parse(data)
	if err != nil {
		return err
	}
	again, err := json.Marshal(r)
	if err != nil {
		return err
	}
	want, err := canon.Parse(again)
	if err != nil {
		return err
	}
	a, err := canon.Marshal(got)
	if err != nil {
		return err
	}
	b, err := canon.Marshal(want)
	if err != nil {
		return err
	}
	if !bytes.Equal(a, b) {
		return errors.New("result record holds something that is not a result field")
	}
	return nil
}

// OpenResult verifies a result and decrypts its body.
func OpenResult(data []byte, agentPublic ed25519.PublicKey, private []byte) (Result, []byte, error) {
	var r Result
	if err := json.Unmarshal(data, &r); err != nil {
		return r, nil, err
	}
	if err := strictResult(data, r); err != nil {
		return Result{}, nil, err
	}
	msg, err := signedFields(r)
	if err != nil {
		return r, nil, err
	}
	if len(agentPublic) != ed25519.PublicKeySize || !ed25519.Verify(agentPublic, msg, r.Signature) {
		return r, nil, errors.New("bad signature")
	}
	if sealedHash(r.Sealed) != r.SealedSHA256 {
		return r, nil, errors.New("sealed content does not match its hash")
	}
	ad, err := aad(r.JobID, r.Attempt, r.AgentID, r.Tenant)
	if err != nil {
		return r, nil, err
	}
	body, err := open(r.Sealed, private, ad)
	return r, body, err
}
