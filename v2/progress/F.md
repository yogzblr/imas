# Stream F: collector configuration

## Done

- `internal/configsync`: wire types, set hash (the three vectors), verification
  (signatures, tenant, group, keys, counters, versions, expiry, exact file
  match, hash), state on disk, apply per collector (stage, validate, switch,
  reload or restart, health, rollback, crash recovery), the sync loop (poll,
  jitter, back-off, mTLS, immediate poll after an apply).
- `jobctl config` (with eight faults) and `jobctl serve-sync`.
- Fake-collector tests on Linux and Windows (workflow), real Fluent Bit v5.2.2,
  Alloy v1.23.0 and OpenTelemetry Collector v0.167.0 (check 7, Linux).
- Contract notes, run instructions, examples.

## Next

Stream I: see the PR's list of what it must prove.

## Not verified

- **Windows has not been run by me**; the first CI run is the first Windows
  run. Directory rename on Windows fails if a collector holds a handle inside
  the directory; the real collectors were not tried there.
- The PowerShell commands in `docs/F.md`.
- Real collectors on Windows; the sync loop under `agent serve`; an update that
  waits for an apply; the collector commands for systemd and Windows
  services (`examples/F/collectors.*.json` are examples, not run).
- Fluent Bit `POST /api/v2/reload` is not used (see contract-F.md).
