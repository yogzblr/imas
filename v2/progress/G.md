# Stream G: updater

## Done
- `internal/updater`: manifest seal/sign/open, semver, config, fetch (folder, https),
  apply with journal, rollback, recovery. `cmd/updater` (`apply`, `recover`, `version`).
- `jobctl update` with faults. Unit tests (fake service + real built fake agent),
  e2e refusals (`e2e/G_update_test.go`), `.github/workflows/v2-G.yml` (Linux and Windows).

## Next
Stream I: prove with the real service (stream A).

## Not verified
- Windows: only in CI (this session ran Linux).
- Any run with the real `service.Controller`, real agent health, a running job.
