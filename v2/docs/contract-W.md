# Stream W: Windows parity

Choices made where `BUILD-2.md` says nothing. Each is the narrower one.

## run_as on Windows: not supported

By decision (1 January 2027) `run_as` is not supported on Windows, and neither a
stored-password mode nor a LocalSystem logon mode will be built. A job that sets
`run_as` fails with `user_switch_failed` and nothing runs, whatever the name.
The code is as it was before this stream. An earlier version of this stream
built a password-less S4U logon; it was removed.

## goss

- `mount` and `kernel-param` stay refused on Windows: they name Linux kernel
  concepts, so such a check is a mistake, and a refusal says so.
- Per-user and Microsoft Store packages stay unlisted (documented in `B.md`):
  the agent reads the machine's uninstall keys only.
- A service that does not exist fails the check (`no such service`) whatever it
  asserts. Before, `running: false` passed for a misspelt name.

## Real collectors on Windows

- Fluent Bit 5.2.2 (`packages.fluentbit.io`, SHA-256 published beside the zip),
  Alloy v1.23.0 and OpenTelemetry Collector 0.167.0 (release checksums), all
  pinned by SHA-256 in `.github/workflows/v2-agent.yml`.
- Windows has no SIGHUP. Fluent Bit is reloaded with `POST /api/v2/reload`; the
  Collector has no reload there and is restarted (a service wrapper's job; the
  test plays the wrapper). The test input is `dummy`, which every build has.

## SQL

`IMAS_REQUIRE_SQL` (for example `mysql,sqlserver`) turns a missing DSN for that
driver from a skip into a failure, so CI cannot pass by skipping. SQL Server
runs in a container on Linux amd64 (no arm64 image) and as SQL Server Express
on Windows, in CI only, as test servers and not as dependencies.
