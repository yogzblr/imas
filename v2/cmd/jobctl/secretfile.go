package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/getsops/sops/v3/decrypt"
)

// addSecrets puts each name=@file into payload.secrets. The agent only ever
// sees the clear value inside the sealed payload, so it needs no age or SOPS
// keys.
func addSecrets(s *spec, args, identities []string) error {
	if s.Payload == nil {
		s.Payload = map[string]any{}
	}
	secrets, ok := s.Payload["secrets"].(map[string]any)
	if !ok {
		if s.Payload["secrets"] != nil {
			return errors.New("payload.secrets is not a map")
		}
		secrets = map[string]any{}
		s.Payload["secrets"] = secrets
	}
	for _, a := range args {
		name, file, ok := strings.Cut(a, "=@")
		if !ok || name == "" || file == "" {
			// The argument is not echoed: it may be a secret typed in full.
			return errors.New("-secret takes name=@file; a value on the command line is not accepted")
		}
		if _, dup := secrets[name]; dup {
			return fmt.Errorf("secret %q is given twice", name)
		}
		value, err := readSecret(file, identities)
		if err != nil {
			return fmt.Errorf("secret %q: %w", name, err)
		}
		secrets[name] = value
	}
	return nil
}

var sopsMarker = regexp.MustCompile(`(?m)^\s*"?sops"?\s*:|"sops"\s*:\s*\{|^sops_mac=|^\[sops\]`)

// readSecret returns the clear content of the file without one trailing
// newline. An encrypted file that cannot be decrypted is an error, never sent
// as it is.
func readSecret(path string, identities []string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	switch {
	case bytes.HasPrefix(data, []byte(armor.Header)):
		data, err = decryptAge(armor.NewReader(bytes.NewReader(data)), identities)
	case bytes.HasPrefix(data, []byte("age-encryption.org/")):
		data, err = decryptAge(bytes.NewReader(data), identities)
	case sopsMarker.Match(data):
		// SOPS finds its own keys, for age in SOPS_AGE_KEY_FILE.
		format := map[string]string{".yaml": "yaml", ".yml": "yaml", ".json": "json", ".env": "dotenv", ".ini": "ini"}[filepath.Ext(path)]
		if format == "" {
			format = "binary"
		}
		data, err = decrypt.File(path, format)
	case bytes.Contains(data, []byte("ENC[AES256_GCM,")):
		err = errors.New("looks SOPS-encrypted but has no SOPS metadata")
	}
	if err != nil {
		return "", err
	}
	text := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	return text, nil
}

func decryptAge(r io.Reader, identities []string) ([]byte, error) {
	var ids []age.Identity
	for _, path := range identities {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		got, err := age.ParseIdentities(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("identity file %s is not valid", path)
		}
		ids = append(ids, got...)
	}
	if len(ids) == 0 {
		return nil, errors.New("an age file needs -identity")
	}
	clear, err := age.Decrypt(r, ids...)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(clear)
}
