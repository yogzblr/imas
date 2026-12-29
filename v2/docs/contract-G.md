# Contract notes: stream G

BUILD.md gives the manifest fields but not its framing. Choices:

- `update.v1` = `{"version":1,"tenant","group","sealed":{alg,key_id,enc,ciphertext}}`.
  The sealed plaintext is the signed manifest JSON. HPKE as for jobs (X25519,
  HKDF-SHA256, AES-128-GCM), `info` empty, AAD = canonical JSON of
  `{"purpose":"update.v1","tenant","group"}`.
- Manifest `version` is the format version (1). The signature is Ed25519 over
  canonical JSON of every field except `signature`; `key_id` selects a release key.
  Unknown fields are refused even when signed.
- Only component `agent` is installable; any other component fails the update.
  Entries for other os/arch are ignored; exactly one must match this platform.
- Repository layout: `<repo>/agent/<version>/<os>-<arch>/agent[.exe]`.
- Versions are `MAJOR.MINOR.PATCH[-pre]`, no build metadata; `0.0.0-dev` is the
  unset build version and sorts below `0.0.0`.
- No expiry in the manifest: a replay can only install a version that is newer
  than the highest installed, so it repeats the signed intent.
- Health: record version == manifest version and `time` after the start call.
- The updater does not update itself (component `updater` is refused).
