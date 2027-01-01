# Stream W: Windows parity

Branch v2/W, pull request 362 into v2-agent2. Choices in `docs/contract-W.md`.

## Done, with the CI job that ran it
- `run_as` on Windows: LocalSystem agent, password-less S4U logon, child created with that token in the Job Object, job directory limited to the account and LocalSystem. Job `run_as as LocalSystem`: unknown account and a group are `invalid_user`; a disabled account (Guest) is `user_switch_failed`; a created local account runs `whoami` as itself, its directory lists only it and SYSTEM; nothing left behind. Test `internal/agent` covers own-account and the access list; as a non-LocalSystem user the switch fails closed (`TestARunAsWindows`, when not SYSTEM).
- Real Fluent Bit 5.2.2, Alloy 1.23.0 and OpenTelemetry Collector 0.167.0 on Windows (SHA-256 pinned): apply, invalid set (Fluent Bit), partly applied set (Alloy), invalid set (Collector), rollback of each. Job `Real collectors (windows-latest)`.
- run_sql: MySQL on Windows and Linux arm64, SQL Server on Linux amd64 (container) and Windows (Express). `IMAS_REQUIRE_SQL` makes a missing server a failure.
- The suite on linux/arm64: job `Test (ubuntu-24.04-arm)` (race detector, faults script).
- goss: a missing service fails; `mount` and `kernel-param` stay refused on Windows (decision in `contract-W.md`).

## Not verified
See `REPORT.md`, "Not run or not checked".
