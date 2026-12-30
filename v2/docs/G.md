# Stream G: the updater

    go build -o . ./cmd/updater ./cmd/jobctl ./cmd/agent
    ./jobctl init -dir demo
    # a release: copy the agent binary into the repository and sign a manifest
    ./jobctl update -backend demo/backend.json -version 1.1.0 -binary ./agent -repo demo/repo -out demo/update.json
    ./updater apply -config demo/updater.json -update demo/update.json
    ./updater recover -config demo/updater.json     # after a crash or reboot
PowerShell: the same with `.\updater.exe`, `.\jobctl.exe`, `.\agent.exe`.

`apply` verifies, stages, self-tests, waits for the exclusive lock, stops the
service, swaps the file, starts the service and waits up to 60 s for a health
record of the new version (`-health-timeout` may only shorten this). If the
agent does not come up, or does not stay healthy for the stable period
(`stable_period_seconds`, default 300), the previous one is put back. Nothing changes before the
service is stopped. `jobctl update -fault bad-signature|bad-hash|unknown-key|wrong-ring|wrong-tenant`
writes updates that must change nothing.

Updates need a service named `service_name` (stream A's `service.Controller`).
Until A merges, a good update stops at "service: not built", unchanged.

## Order and why
1. HPKE open, then Ed25519 signature (release key), strict decode.
2. tenant, group, ring; component `agent` only; entry for this os/arch.
3. `min_version` <= installed; version >= installed and >= highest installed
   before (`state.json`); equal is a no-op.
4. Fetch from the repository (folder: regular files only; https: CA file only,
   no redirect off the host), SHA-256 while copying, 1 GiB cap.
5. Staged binary: `version` equals the manifest, `selftest` passes.
6. `updater.lock` (one updater), recover any journal, then `lock.Exclusive`
   on the agent lock (waits for jobs and config applies; new ones queue).
7. Journal `stopping` -> stop -> `swapping` -> rename -> `starting` -> start ->
   health -> `watching` -> `committed` -> `state.json`. A kill at any point leaves a journal;
   `recover` (and the next `apply`) rolls back every phase but `committed`.
   After the journal is written, signals no longer cancel the update.

## To wire elsewhere (not mine)
- The service unit (A/I) should run `updater recover` before starting the agent
  after a reboot.
- `updater.json` permissions on Windows are not checked (only on Linux).
