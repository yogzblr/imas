# Stream I: integration

> **30 December 2026:** `ssh` and `winrm` and their tests are removed. The
> notes below record the integration as it was.

## Done

- All of streams 0 and A to G combined; `internal/deps` removed, `go.mod` tidy.
- Root causes of the two Windows failures seen on commit 3e5151b2
  (`REPORT.md`), with fixes.
- End-to-end tests through `jobctl` and the built binaries for appdeploy,
  `ssh`, `winrm`, Kubernetes and helm, configuration sync and updates against
  the real service manager (`e2e/I_*_test.go`), on the runners in CI.
- `README.md` (commands CI runs on Linux and Windows), `CONTRACT.md`,
  `REPORT.md`, `examples/I/` with a demo against the three real collectors.

## Next

- Security review.
- The open items in `REPORT.md`, first: a unit that runs `updater recover` at
  boot.

## Not verified

See "Not run or not checked" in `REPORT.md`.
