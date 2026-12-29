package updater

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/json"
	"testing"

	"github.com/yogzblr/imas/v2/internal/canon"
	"github.com/yogzblr/imas/v2/internal/envelope"
)

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustSignMap(t *testing.T, m map[string]any, k ed25519.PrivateKey) []byte {
	t.Helper()
	msg, err := canon.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Sign(k, msg)
}

// sealRaw seals arbitrary plaintext as an update record.
func sealRaw(t *testing.T, plain []byte, tenant, group string, encPublic []byte) []byte {
	t.Helper()
	ad, _ := aad(tenant, group)
	ek, _ := ecdh.X25519().NewPublicKey(encPublic)
	pk, _ := hpke.NewDHKEMPublicKey(ek)
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES128GCM(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := s.Seal(ad, plain)
	if err != nil {
		t.Fatal(err)
	}
	return mustJSON(t, Update{Version: FormatVersion, Tenant: tenant, Group: group,
		Sealed: envelope.Sealed{Alg: "HPKE", KeyID: "u", Enc: enc, Ciphertext: ct}})
}
