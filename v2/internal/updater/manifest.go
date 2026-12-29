// Package updater replaces the agent binary from a signed, sealed release
// manifest (build step 11).
//
// The manifest never carries an artifact location: the binary is read from the
// repository named in updater.json (docs/design/requirements.md item 20).
package updater

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	"github.com/yogzblr/imas/v2/internal/canon"
	"github.com/yogzblr/imas/v2/internal/envelope"
)

// FormatVersion is the "version" of update.v1 and of the manifest inside it.
const FormatVersion = 1

// ComponentAgent is the only component this updater installs. Any other name
// is refused, so a manifest cannot ask for something the updater was not built
// to handle.
const ComponentAgent = "agent"

// Component is one installable binary for one platform.
type Component struct {
	Component  string `json:"component"`
	Version    string `json:"version"`
	MinVersion string `json:"min_version"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	SHA256     string `json:"sha256"`
}

// Manifest is the release manifest. It is signed with a release key, which is
// not a job key, and then sealed to the updater (see Update).
type Manifest struct {
	Tenant     string      `json:"tenant"`
	Group      string      `json:"group"`
	Ring       string      `json:"ring"`
	Components []Component `json:"components"`
	KeyID      string      `json:"key_id"`
	Signature  []byte      `json:"signature,omitempty"`
	Version    int         `json:"version"`
}

// Update is update.v1, the record that reaches the updater: the manifest
// sealed with HPKE (X25519, HKDF-SHA256, AES-128-GCM) to the updater's key.
// Tenant and group are bound to the ciphertext as authenticated data.
type Update struct {
	Version int             `json:"version"`
	Tenant  string          `json:"tenant"`
	Group   string          `json:"group"`
	Sealed  envelope.Sealed `json:"sealed"`
}

const hpkeAlg = "HPKE"

func aad(tenant, group string) ([]byte, error) {
	return canon.Marshal(map[string]any{"purpose": "update.v1", "tenant": tenant, "group": group})
}

// Sign signs m with the release key and returns the update record sealed to
// the updater's public key.
func Sign(m Manifest, releaseKey ed25519.PrivateKey, encKeyID string, encPublic []byte) ([]byte, error) {
	m.Signature = nil
	msg, err := canon.Marshal(m)
	if err != nil {
		return nil, err
	}
	m.Signature = ed25519.Sign(releaseKey, msg)
	return Seal(m, encKeyID, encPublic)
}

// Seal seals an already signed manifest. It exists so that tests and jobctl can
// build records whose manifest was damaged after signing.
func Seal(m Manifest, encKeyID string, encPublic []byte) ([]byte, error) {
	plain, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	ad, err := aad(m.Tenant, m.Group)
	if err != nil {
		return nil, err
	}
	ek, err := ecdh.X25519().NewPublicKey(encPublic)
	if err != nil {
		return nil, err
	}
	pk, err := hpke.NewDHKEMPublicKey(ek)
	if err != nil {
		return nil, err
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES128GCM(), nil)
	if err != nil {
		return nil, err
	}
	ct, err := sender.Seal(ad, plain)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(Update{
		Version: FormatVersion, Tenant: m.Tenant, Group: m.Group,
		Sealed: envelope.Sealed{Alg: hpkeAlg, KeyID: encKeyID, Enc: enc, Ciphertext: ct},
	})
	if err == nil && len(out) > envelope.MaxRecord {
		err = errors.New("update record is over the size limit")
	}
	return out, err
}

// Open decrypts a record with one of the updater's keys (encKeys, key id to
// X25519 private key) and verifies the manifest's signature against
// releaseKeys. Nothing in the manifest is used before the signature has been
// checked, and a manifest with any field this version does not know is refused.
func Open(record []byte, encKeys, releaseKeys map[string][]byte) (Manifest, error) {
	var m Manifest
	if len(record) > envelope.MaxRecord {
		return m, errors.New("update record is over the size limit")
	}
	var u Update
	if err := strictDecode(record, &u); err != nil {
		return m, fmt.Errorf("update record: %w", err)
	}
	if u.Version != FormatVersion {
		return m, fmt.Errorf("update record version %d is not supported", u.Version)
	}
	if u.Sealed.Alg != hpkeAlg {
		return m, fmt.Errorf("unsupported algorithm %q", u.Sealed.Alg)
	}
	priv, ok := encKeys[u.Sealed.KeyID]
	if !ok {
		return m, fmt.Errorf("sealed to unknown key %q", u.Sealed.KeyID)
	}
	ad, err := aad(u.Tenant, u.Group)
	if err != nil {
		return m, err
	}
	plain, err := open(u.Sealed, priv, ad)
	if err != nil {
		return m, errors.New("update record cannot be decrypted")
	}

	raw, err := canon.Parse(plain)
	if err != nil {
		return m, fmt.Errorf("manifest: %w", err)
	}
	keyID, _ := raw["key_id"].(string)
	pub, ok := releaseKeys[keyID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return m, fmt.Errorf("unknown release key %q", keyID)
	}
	var sig struct {
		Signature []byte `json:"signature"`
	}
	if err := json.Unmarshal(plain, &sig); err != nil {
		return m, err
	}
	delete(raw, "signature")
	msg, err := canon.Marshal(raw)
	if err != nil {
		return m, err
	}
	if !ed25519.Verify(pub, msg, sig.Signature) {
		return m, errors.New("manifest: bad signature")
	}
	// The signed bytes, not the original, are decoded, and unknown fields are
	// an error: a manifest this build does not fully understand is not run.
	if err := strictDecode(msg, &m); err != nil {
		return m, fmt.Errorf("manifest: %w", err)
	}
	if m.Version != FormatVersion {
		return m, fmt.Errorf("manifest version %d is not supported", m.Version)
	}
	if m.Tenant != u.Tenant || m.Group != u.Group {
		return m, errors.New("manifest: tenant or group differs from the record's")
	}
	return m, nil
}

func open(s envelope.Sealed, private, ad []byte) ([]byte, error) {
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

func strictDecode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the JSON value")
	}
	return nil
}

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Check validates the manifest's own fields, apart from the identity checks
// that need the updater's configuration.
func (m Manifest) Check() error {
	if len(m.Components) == 0 {
		return errors.New("manifest lists no components")
	}
	for _, c := range m.Components {
		if c.Component != ComponentAgent {
			return fmt.Errorf("component %q is not supported", c.Component)
		}
		if _, err := parseVersion(c.Version); err != nil {
			return fmt.Errorf("component %s: version: %w", c.Component, err)
		}
		if c.MinVersion != "" {
			if _, err := parseVersion(c.MinVersion); err != nil {
				return fmt.Errorf("component %s: min_version: %w", c.Component, err)
			}
		}
		if c.OS == "" || c.Arch == "" {
			return fmt.Errorf("component %s: os and arch are required", c.Component)
		}
		if !sha256Pattern.MatchString(c.SHA256) {
			return fmt.Errorf("component %s: sha256 is not 64 lower-case hex digits", c.Component)
		}
		if _, err := hex.DecodeString(c.SHA256); err != nil {
			return err
		}
	}
	return nil
}
