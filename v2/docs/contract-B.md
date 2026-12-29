# Contract notes: stream B

Choices made where `BUILD.md` and `docs/contract-0.md` say nothing. The schemas
in `v2/schemas/` are unchanged.

## http

- Default timeout 30 s when `timeout_seconds` is absent; default expected status
  is any 2xx when `expect_status` is absent.
- Output `{"status","body","truncated","extracted","duration_ms"}`. On a failed
  expectation the job fails and the same output is still returned.
- `extract` values are the gjson value as a string (`"true"`, `"1"`, raw JSON
  for objects). A missing path fails the job.
- A `Host` header sets the request's host.
- Redirects: see `docs/B.md`.

## run_sql

- Output as in `contract-0.md`: `rows`, `row_count` for a query, `rows_affected`
  otherwise, with `truncated` and `duration_ms`. `rows_affected` is omitted if
  the driver cannot say.
- Query or exec is decided by the statement's first keyword (list in `B.md`).
- `max_bytes` bounds the JSON encoding of the rows, not the whole output.

## goss

- Output `{"passed","report","truncated"}`; `report` is goss's `json` output
  format with `sort`.
- Resource types `port`, `package`, `service`, `mount`, `kernel-param` are
  refused on Windows (a failed job, nothing run).
- The gossfile is written to a temporary directory for the duration of the
  call; variables never are.

## Needed from other streams

- Stream A: set `TMPDIR`, `TMP` and `TEMP` to the job directory before starting
  the child, so the gossfile is created inside it (step 3). Nothing else in B
  depends on `actions.Job.Dir`.
- Stream C: call `httpx.Run` and `sqlx.Run` for the `http` and `run_sql` steps.
  Their errors already read `http: ...` and `run_sql: ...`.
