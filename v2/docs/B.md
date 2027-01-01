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
and Windows, with real PostgreSQL on both (on pull requests into `v2-agent` and
`main`), and the Linux end-to-end tests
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
process, user, group, interface, matching**, unchanged from goss. Notes:

- `process` names include `.exe` on Windows (`name.exe`).
- **`mount` and `kernel-param` are refused** with "resource type is not
  supported on windows", in included files too.
- `command` runs under `cmd /c` on Windows.
- In YAML, write Windows paths in single quotes: in double quotes `\U` is an
  escape and the file does not parse.
- A `gossfile:` include is relative to the directory the gossfile is written
  to; a path with a drive letter does not work (as before).
- Not tested on Windows: `file` options other than `exists`, `filetype` and
  `contains`; `command` with `stderr`; `http` with headers or authentication;
  `dns` with `addrs` or `server`.
- Only one validation runs at a time (goss keeps its template filter in a
  package variable). A validation cut off by the job deadline is abandoned, not
  stopped; the executor child exits with it.

#### Checks the agent runs itself

goss's `service`, `package` and `port` do not work on Windows, and it has no
registry or feature type, so on Windows the agent loads the gossfile (with
goss's template filter and types, `gossfile:` includes merged as goss does) and
runs these itself. The report and summary are goss's. All of them only read.

A check that cannot be read (access denied, query failed, unknown name, job
deadline) fails with the reason, whatever it asserts.

**service** (Service Control Manager, by service name, not display name):
`running`; `enabled`, which is a start type of automatic (delayed or not), or
boot or system for a driver. A service that does not exist is not running and
not enabled, but the check **fails** ("no such service"), whatever it asserts,
so a misspelt name cannot pass `running: false`. A trigger-start
service is not enabled. `runlevels` is refused.

**package** (`Uninstall` keys under HKLM, 64-bit and 32-bit views):
`installed`, `versions` (`DisplayVersion`), matched on the whole `DisplayName`,
ignoring case. **Per-user installs are not listed**, nor are Store apps.
Entries hidden from "Apps & features" are. If any entry cannot be read,
`installed` is true for a match it did find, and otherwise fails; `versions`
fails.

**port** (`GetExtendedTcpTable`, `GetExtendedUdpTable`): `listening`, `ip`, for
`tcp:`, `tcp6:`, `udp:`, `udp6:` (a bare number is `tcp:`). As on Linux, a
dual-stack socket is under `tcp6`/`udp6` only.

**registry**:

    registry:
      'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion':
        exists: true
        values:
          ProductName:
            type: REG_SZ
            data: Windows Server 2022 Standard

- Keys start with `HKLM`, `HKCR`, `HKU` or `HKCC` (or the long names). `HKCU`
  is refused: it is the agent account's own hive. `HKCR` includes that
  account's per-user classes, as Windows merges them.
- `view: 32` reads the 32-bit view; the default is 64.
- Each value takes `exists`, `type` and `data`, at least one. `''` names the
  default value. `data` is a string (`REG_SZ`, `REG_EXPAND_SZ`, not expanded),
  a list (`REG_MULTI_SZ`), a number (`REG_DWORD`, `REG_QWORD`) or lower case
  hex (other types). A missing value fails `type` and `data`, negated too.
- Data is read into the report only for values with `data`. **It is masked only
  where it holds a value passed in `vars`** (four characters or more); name no
  value whose data is a secret the job does not already hold.

**windows-feature**:

    windows-feature:
      Web-Server:
        installed: true

- Server editions take the names `Get-WindowsFeature` uses; client editions
  take optional-feature names (`IIS-WebServerRole`). Names ignore case.
- All features are listed once per run by Windows PowerShell
  (`System32\WindowsPowerShell\v1.0`, `-NoProfile -NonInteractive`, a fixed
  script that is given no names): `Get-WindowsFeature` on a server,
  `Win32_OptionalFeature` on a client. `Get-WindowsFeature` needs elevation.
- The query is slow: about 10 s on the CI runner. Give a job with
  `windows-feature` at least 120 s.
- A feature waiting for a restart fails both `installed: true` and `false`.
- **Not tested: the client edition path** (the CI runner is Windows Server).
  Only its parsing is, against made up output.

Also not tested: ARM64; a Windows Server with features pending a restart; a
non-elevated agent.

## For stream I to prove

Windows end to end (jobs on Windows need stream A). Each through `jobctl` and the real
`agent`, on `windows-latest`, in `e2e/B_*_test.go` (remove the `!windows`
build constraint and add Windows platform helpers):

1. `http`: success, failed expectation with the response kept, and a job whose
   header and body secrets appear in no log, state file or error (`TestBHTTP`,
   `TestBHTTPSecretsStayOut`).
2. `run_sql` against the runner's PostgreSQL: a query, a failure whose error and
   log hold no password (`TestBRunSQL`).
3. `goss`: a passing and a failing file (`TestBGoss` with Windows paths).
   `port` and the `mount` refusal on Windows: `TestBGossWindowsChecks`.
4. Allowlist: `http`, `goss`, `run_sql` refused when not allowed
   (`TestBAllowlist`).
5. Timeout and cancel of a `goss` command and of a `run_sql` statement leave no
   process behind (check 3), and the goss directory is gone.
6. appdeploy using the real `http` and `run_sql` steps (stream C wires them).
7. SQL Server and MySQL with real servers (neither has been run by this stream).
8. Check 1, 4 and 5 for these actions inside an appdeploy job.
