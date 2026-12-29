package updater

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

func testKeys(t *testing.T) (relPriv ed25519.PrivateKey, rel, enc map[string][]byte, encPub []byte) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, map[string][]byte{"r": pub}, map[string][]byte{"u": x.Bytes()}, x.PublicKey().Bytes()
}

func goodManifest() Manifest {
	return Manifest{Tenant: "acme", Group: "web", Ring: "prod", KeyID: "r", Version: FormatVersion,
		Components: []Component{{Component: "agent", Version: "1.2.3", OS: "linux", Arch: "amd64", SHA256: strings.Repeat("ab", 32)}}}
}

func TestSignOpenRoundTrip(t *testing.T) {
	priv, rel, enc, pub := testKeys(t)
	rec, err := Sign(goodManifest(), priv, "u", pub)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Open(rec, enc, rel)
	if err != nil {
		t.Fatal(err)
	}
	if m.Components[0].Version != "1.2.3" || m.Check() != nil {
		t.Fatalf("%+v", m)
	}
	if bytes.Contains(rec, []byte("1.2.3")) || bytes.Contains(rec, []byte("acme-secret")) {
		t.Error("the manifest is not sealed")
	}
}

func TestOpenRefusals(t *testing.T) {
	priv, rel, enc, pub := testKeys(t)
	otherPriv, _, _, _ := testKeys(t)

	sealed := func(m Manifest) []byte {
		r, err := Seal(m, "u", pub)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	signed := func(m Manifest, k ed25519.PrivateKey) []byte {
		r, err := Sign(m, k, "u", pub)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	good := goodManifest()

	// A manifest changed after signing.
	tampered := good
	tampered.Signature = ed25519.Sign(priv, []byte("something else"))
	// Signed by a key the updater does not trust.
	unknownKey := good
	unknownKey.KeyID = "nope"
	wrongVersion := good
	wrongVersion.Version = 2

	// A field the build does not know, correctly signed.
	extra := func() []byte {
		m := map[string]any{}
		raw, _ := json.Marshal(good)
		_ = json.Unmarshal(raw, &m)
		delete(m, "signature")
		m["url"] = "https://evil.example/agent"
		// sign canonical form of everything but signature
		sig := mustSignMap(t, m, priv)
		m["signature"] = sig
		plain, _ := json.Marshal(m)
		return sealRaw(t, plain, good.Tenant, good.Group, pub)
	}()

	cases := map[string][]byte{
		"bad signature":       sealed(tampered),
		"unknown release key": signed(unknownKey, priv),
		"untrusted signer":    signed(good, otherPriv),
		"wrong format":        signed(wrongVersion, priv),
		"unknown field":       extra,
		"not json":            []byte("hello"),
		"plain manifest":      mustJSON(t, good),
	}
	for name, rec := range cases {
		if _, err := Open(rec, enc, rel); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// Damaged ciphertext, and a record whose outer tenant was changed.
	rec := signed(good, priv)
	var u Update
	_ = json.Unmarshal(rec, &u)
	u.Sealed.Ciphertext[0] ^= 1
	if _, err := Open(mustJSON(t, u), enc, rel); err == nil {
		t.Error("damaged ciphertext accepted")
	}
	_ = json.Unmarshal(rec, &u)
	u.Tenant = "other"
	if _, err := Open(mustJSON(t, u), enc, rel); err == nil {
		t.Error("changed tenant accepted")
	}
	// Sealed to a key the updater does not hold.
	_ = json.Unmarshal(rec, &u)
	u.Sealed.KeyID = "x"
	if _, err := Open(mustJSON(t, u), enc, rel); err == nil {
		t.Error("unknown encryption key accepted")
	}
}

func TestCheck(t *testing.T) {
	bad := map[string]func(*Manifest){
		"no components":   func(m *Manifest) { m.Components = nil },
		"other component": func(m *Manifest) { m.Components[0].Component = "updater" },
		"bad version":     func(m *Manifest) { m.Components[0].Version = "../1.0.0" },
		"bad min":         func(m *Manifest) { m.Components[0].MinVersion = "x" },
		"no os":           func(m *Manifest) { m.Components[0].OS = "" },
		"short sha":       func(m *Manifest) { m.Components[0].SHA256 = "abc" },
		"upper sha":       func(m *Manifest) { m.Components[0].SHA256 = strings.Repeat("AB", 32) },
	}
	for name, f := range bad {
		m := goodManifest()
		f(&m)
		if m.Check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
