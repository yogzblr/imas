# Build prompt 11: agent observability (draft)

**Draft. Do not run until the owner has accepted [../design.md](../design.md)
section 11 and answered its open questions.**

```
Implement v2/docs/design.md section 11 in v2/. Read CLAUDE.md, v2/CLAUDE.md,
v2/CONTRACT.md and that design first. Commit as `O: <what>`, draft PR into main.

Step 1 (no new dependency): job id, attempt, lane and type on every job line, one
started and one terminal line for every job type, reason_code on refusals, and a
capped, rotating log file on Windows with the same ownership and permission checks
as other agent files. Stop and report.

Step 2, only if I say so: metrics and traces by OTLP/HTTP to a loopback endpoint,
off by default, using the OpenTelemetry Go SDK. Run scripts/licenses.sh check and
report binary size before and after.

Rules
- OBS-01 to OBS-08 in v2/docs/requirements.md.
- No payload, parameter, output, secret or `with` value in any signal: add a test
  that puts a marker secret in each job type and searches logs and exported data.
- A dead or slow endpoint must not delay a job, a configuration apply or an
  update: test it.
- No listening port. No change to job.v1 or job-result.v1.
- Test on Linux and Windows, including a real Windows service writing its log.
```
