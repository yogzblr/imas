# Stream B: http, run_sql, goss

## Done

- `internal/actions/httpx`, `sqlx`, `gossx` implemented, with unit tests.
- `v2/e2e/B_actions_test.go` (Linux): each action through `jobctl` and the agent.
- `.github/workflows/v2-B.yml`: the packages on Linux and Windows.

## Next

- Record CI results for Windows in `docs/B.md`.

## Not verified

- SQL Server and MySQL: tested only when their DSN is set; never run here.
- Windows end to end: not run (stream I, after A).
