# v2: single-binary agent

Step 1 and the foundation for the parallel build (`BUILD.md`): a job read from a
file, verified and run on Linux. No network code yet. How the pieces fit:
`docs/0.md`.

## Try it

    go build -o . ./cmd/agent ./cmd/jobctl
    ./jobctl init -dir demo
    ./jobctl job -backend demo/backend.json -command 'uname -a' -out demo/job.json
    ./agent run -config demo/agent.json -job demo/job.json -result demo/result.json
    ./jobctl result -backend demo/backend.json -in demo/result.json

`agent.json` and `backend.json` hold private test keys. Do not commit them.
`./jobctl examples -dir demo/specs` writes a spec per use case for
`jobctl job -spec`. Needs Go 1.26 or later (`crypto/hpke`).

## What happens to a job

1. Signature (Ed25519 over canonical JSON of every field), then tenant, agent,
   validity window, lane, type and timeout.
2. Payload decrypted (HPKE).
3. Job id and attempt recorded, so a copied file cannot run again.
4. `run_as` checked, then the action allowlist and the payload's schema.
5. The binary starts itself to run the action. The process group is killed on
   timeout and when the action ends.
6. A signed, sealed `job-result.v1` is written.

## Not built yet

`run_sql`, `http`, `goss` and `appdeploy` (they fail with "not built"), `run_as`
(such jobs fail), cancel, Windows execution (jobs fail), service mode,
configuration sync, the updater, any network job source, key rotation and a cap
on jobs' memory or CPU. A process that starts its own session escapes the
process-group kill; a cgroup would close that. A job that times out returns no
output.

## Choices made where the design says nothing or differs

- HPKE authenticated data is canonical JSON of `job_id`, `attempt`,
  `agent_id`, `tenant`; HPKE `info` is empty. The backend must match.
- `sealed_sha256` is SHA-256 over the raw bytes of `enc` then `ciphertext`.
- A job of type `action` has the payload `{"action": ..., "with": {...}}`.
  See `docs/contract-0.md` for the other choices.
- The core and its child talk over pipes. The design's encrypted job files
  (decision 76) are not built.
- The agent's result key is Ed25519. In the design it is the certificate key,
  whose type is still open.
