# Stream W: Windows parity

Choices made where `BUILD-2.md` says nothing. Each is the narrower one.

## run_as on Windows

- **How the account's logon is obtained: no password is stored or asked for.**
  The agent service runs as LocalSystem (SeTcbPrivilege). It registers as a
  logon process with the Local Security Authority and asks for a
  Service-for-User (S4U, MSV1_0) network logon of the named account. The token
  is made primary and the child is created with it (`CreateProcessAsUser`)
  inside the job's Job Object. The token carries no network credentials, so the
  job cannot reach other machines as that account.
- `run_as` names a user account (`name`, `DOMAIN\name`, `name@domain`). A name
  that does not exist, or is a group or other kind of account: `invalid_user`.
  The agent's own account: no switch. Anything the agent cannot do (not
  LocalSystem, account disabled, locked or expired, no right to log on from the
  network): `user_switch_failed`, and nothing runs. There is no fallback to the
  agent's rights.
- The job directory gets a protected access list: the account and LocalSystem,
  full control, inherited; nobody else. Traversal to it uses the normal
  bypass-traverse right.
- The account must be able to run the agent binary (executor child): the
  install directory needs read and execute for it.
- Not verified: a domain-only account, a group-managed service account,
  profile loading (the child gets the job directory as profile, as on Linux
  without a home).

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
