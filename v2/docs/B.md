# Stream B: http, run_sql, goss

Code: `internal/actions/httpx`, `sqlx`, `gossx`. Each registers itself and is also
the code appdeploy's `http` and `run_sql` steps call (`Run`).

## Run it locally

From `v2/`, in bash (PowerShell: the same commands with `.\jobctl.exe` and
`.\agent.exe`; jobs run on Windows only after stream A):

    go build -o . ./cmd/agent ./cmd/jobctl
    ./jobctl init -dir demo -allow http,run_sql,goss
    ./jobctl job -backend demo/backend.json -spec examples/B/http.yaml -out demo/job.json
    ./agent run -config demo/agent.json -job demo/job.json -result demo/result.json
    ./jobctl result -backend demo/backend.json -in demo/result.json

Specs: `examples/B/`. Tests of the packages (no agent needed, works on Windows):

    go test ./internal/actions/...
    IMAS_TEST_POSTGRES_DSN=postgres://... go test ./internal/actions/sqlx
    # SQL Server and MySQL run when IMAS_TEST_MSSQL_DSN / IMAS_TEST_MYSQL_DSN are set.

CI: `.github/workflows/v2-B.yml` runs the three packages on Linux (with `-race`)
and Windows, with real PostgreSQL on both, and the Linux end-to-end tests
(`e2e/B_actions_test.go`).

## http

Standard library plus gjson. Default method GET, default timeout 30 s
(`timeout_seconds`, also bounded by the job deadline). Without `expect_status`
a non-2xx status fails. The body is capped at 1 MiB (`truncated` is set);
`body_contains` and `extract` see the capped body. `extract` needs a JSON body
and fails if a path is missing. A failed expectation fails the job and the
result is still returned in `output`.

- No option skips TLS verification (the schema and the struct have none).
  `ca_pem` replaces the system roots. TLS 1.2 minimum.
- Redirects: at most 10; https to http is refused; to another host or port no
  header the job set is forwarded and a redirect that would repeat the body
  (307, 308) is refused.
- Errors name the step ("status 503 is not an expected status", "tls:
  certificate signed by an unknown authority", "timed out") and never the URL,
  headers or body.
- Proxy settings come from the environment (`HTTPS_PROXY`).

## run_sql

pgx (stdlib driver), go-mssqldb, go-sql-driver/mysql. `driver` is inferred from
the DSN when absent (`postgres://`, key=value with `host=`, `sqlserver://`,
`user:pw@tcp(...)/db`).

- Placeholders are the driver's own: `$1` PostgreSQL, `?` MySQL, `@p1` SQL
  Server. `params` are scalars; JSON numbers become int64 or float64.
- A statement that starts with SELECT, WITH, SHOW, EXPLAIN, VALUES, DESCRIBE,
  TABLE, EXEC or CALL, or contains `RETURNING` or `OUTPUT`, is a query and
  returns `rows`, `row_count`. Anything else is executed and returns
  `rows_affected`. A data-changing `WITH ... INSERT` without RETURNING is taken
  for a query and reports `row_count` 0.
- `max_rows` (default 1000, at most 100000) and `max_bytes` (default and
  maximum 1 MiB of encoded rows) cut the result and set `truncated`.
- Values: bytes that are valid UTF-8 become strings, other bytes base64; times
  are RFC 3339 UTC; NaN and infinities are strings; duplicate column names get
  `_2`, `_3`.
- Encryption of the connection is whatever the DSN says (`sslmode`, `encrypt`,
  `tls`); the action adds nothing and removes nothing.
- The DSN is parsed with the driver's own parser first, and a bad one fails
  with a fixed message. Every other error passes through a masker that holds
  the DSN, its password and any string parameter of four characters or more.
  The driver's own text (table names, a user name in an auth failure) remains.

## goss

goss v0.4.10 linked as a library. The gossfile is written to a directory made
by `os.MkdirTemp` (under `TMPDIR`/`TMP`, so inside the job directory once A
sets it) and removed on every path; variables are passed inline and never
written. The result is `{"passed", "report"}`; `report` is goss's own JSON
(`results` sorted, `summary`). `passed` false is a failed job. If the report is
over 1 MiB only failures and the summary are kept (`truncated`).

A gossfile can run commands and read files and the environment (`.Env`,
`readFile`): it is allowed by name only. goss's debug log is discarded.

### Windows

goss treats Windows as alpha. Tested on `windows-latest` in CI
(`TestResourceTypes`, run on each push): **file, command, addr, http, dns,
process, user, group, interface, matching**. Notes:

- `process` names include `.exe` on Windows (`name.exe`).
- **`port`, `package`, `service`, `mount` and `kernel-param` are refused on
  Windows** with "resource type is not supported on windows". goss finds no
  listening port there (it reads `/proc`), so `listening: false` would pass for
  an open port. A resource type pulled in with `gossfile:` is not checked.
- `command` runs under `cmd /c` on Windows.
- In YAML, write Windows paths in single quotes: in double quotes `\U` is an
  escape and the file does not parse.
- Not tested on Windows: `file` options other than `exists`, `filetype` and
  `contains`; `command` with `stderr`; `http` with headers or authentication;
  `dns` with `addrs` or `server`.
- Only one validation runs at a time (goss keeps its template filter in a
  package variable). A validation cut off by the job deadline is abandoned, not
  stopped; the executor child exits with it.

## For stream I to prove

Windows end to end (jobs on Windows need stream A). Each through `jobctl` and the real
`agent`, on `windows-latest`, in `e2e/B_*_test.go` (remove the `!windows`
build constraint and add Windows platform helpers):

1. `http`: success, failed expectation with the response kept, and a job whose
   header and body secrets appear in no log, state file or error (`TestBHTTP`,
   `TestBHTTPSecretsStayOut`).
2. `run_sql` against the runner's PostgreSQL: a query, a failure whose error and
   log hold no password (`TestBRunSQL`).
3. `goss`: a passing and a failing file, and the refusal of `port` on Windows
   (`TestBGoss` with Windows paths).
4. Allowlist: `http`, `goss`, `run_sql` refused when not allowed
   (`TestBAllowlist`).
5. Timeout and cancel of a `goss` command and of a `run_sql` statement leave no
   process behind (check 3), and the goss directory is gone.
6. appdeploy using the real `http` and `run_sql` steps (stream C wires them).
7. SQL Server and MySQL with real servers (neither has been run by this stream).
8. Check 1, 4 and 5 for these actions inside an appdeploy job.
