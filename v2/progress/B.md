# Stream B: http, run_sql, goss

## Done

- `internal/actions/httpx`, `sqlx`, `gossx` implemented, with unit tests.
- `e2e/B_actions_test.go` (Linux): each action through `jobctl` and the agent.
- `.github/workflows/v2-B.yml`: the packages on Linux and Windows, real
  PostgreSQL on both. Passing on both (run 52439260653 failed on three Windows
  test and goss findings, fixed; the next run passed).
- Windows goss findings recorded in `docs/B.md`; `port`, `package`, `service`,
  `mount`, `kernel-param` refused there.

## Next

Stream I: the Windows end-to-end runs listed in `docs/B.md`; SQL Server and
MySQL against real servers.

## Not verified

- SQL Server and MySQL: tests skip without their DSN; never run.
- Windows end to end: not run (jobs need stream A).
- The licence check (`scripts/licenses.sh check`) could not run in this session
  (hosts blocked); no dependency was added, all were in `go.mod` from stream 0.
- Linux end-to-end with a real SQL Server or MySQL.

## Change outside stream B's scope (approved by the user)

- `internal/agent/agent_test.go`: removed the `http`, `run_sql` and `goss` cases
  from `TestUnbuiltFails`; they are built now. `appdeploy` and `cancel` stay.
