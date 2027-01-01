# v2 agent: requirements

Last updated 1 January 2027. State of `main` at ceb73bea.

## 1. Scope

The agent is one Go program per host that runs signed jobs and applies signed
collector configuration, plus a separate updater. It supports a telemetry
ingestion platform; the platform's own requirements (gateway, ingest tier, Kafka,
key service, enrolment signer) are outside this document.

Out of scope: `ssh`/`winrm` or any other tool for reaching another host, desired
state and drift reporting, Kubernetes as a telemetry source, and the job backend.

## 2. Status words

- **Built**: on `main` and tested in CI. It does not mean security reviewed twice or proven in production.
- **Partial**: part is on `main`; the note says what is missing.
- **Not built**: no code.
- **Proposed**: suggested here, not decided by the owner.

Status comes from `../REPORT.md` and a code-reading validation of 1 January 2027
(build and Linux tests run; 20 tests skipped for lack of servers; Windows tests not
run locally).

## 3. Functional requirements

FR numbers are the platform's, kept for traceability. Text is cut to the agent's part.

| ID | Requirement | Status | Note |
|---|---|---|---|
| FR-17 | Manage Fluent Bit, OpenTelemetry Collector and Alloy through the agent sync API: 60 s poll over mTLS, validate, apply, keep last good, collectors independent, report state and health | Partial | Loop built; tested against `jobctl serve-sync`, no real config service |
| FR-18 | OpenTelemetry Collector files merged in name order, with validation and rollback | Partial | Real collector on Linux only |
| FR-19 | Alloy configured the same way; no `remotecfg` | Partial | Real Alloy on Linux only |
| FR-21 | Per-category files applied in name order; tenant file replaces shared file | Partial | Default configs are installed by delivery tooling, not built |
| FR-22 | Enrolment with a token, machine fingerprint and CSR; renewal; 30-day grace renewal | Not built | |
| FR-24 | Place a rotated group key without losing buffered data | Not built | |
| FR-28 to FR-31, FR-34 | Packages, deploy CLI, collector installation, Ansible playbook | Not built | The agent can install itself as a service |
| FR-32 | One proxy setting for the agent, updater and jobs | Partial | Sync client and job children get no proxy |
| FR-33 | Install, status, upgrade, uninstall on Linux and Windows; uninstall revokes | Partial | Service install, start, stop, status, uninstall only |
| FR-54 | Config sync is isolated from jobs, with its own recover and watchdog | Partial | Separate goroutine; no recover or watchdog |
| FR-55 | Job channel with executor and control lanes, cancel, leases, results | Partial | Lanes and cancel built; jobs read from files, no network channel |
| FR-56 | Verify signature, identity, validity, allowlist; sealed payload and result; `run_as` | Partial | `run_as` is Linux only; on Windows the job fails |
| FR-57 | Separate updater: signed manifest, hash, self-test, job lock, rollback | Partial | Updates the agent only; no network poll for the desired version. Wording of `min_version` to settle |
| FR-59 | Protect job inputs and outputs on the host | Partial | Per-job directory and stdin pipe; no encrypted job files, no tmpfs |
| FR-61 | Config change hint | Not built | |
| FR-63 | Verify signed files and manifests; refuse lower versions and counters | Partial | Built for configuration; key-set rollover not built |
| FR-69 | Report the clock in each sync request | Partial | Agent sends it; the server side does not exist |
| FR-70 | Resource limits, soft watchdog, self-report | Partial | Only uptime is reported |
| FR-71 | App deploy workflow from a signed job, per-step result | Built | Kubernetes and helm not tested from Windows |
| FR-72 | One-time shell, SQL and HTTP jobs | Built | SQL Server not tested; MySQL not tested on Windows |
| FR-73 | goss validation on Linux and Windows | Built | Gaps in section 5; client-edition Windows feature check not tested |
| FR-74 | Security review rules: 24 h job validity, process tree kill, file ownership, 5-minute update commit | Built | No second security review of the fixes. Linux without writable cgroup v2 has two escape cases (`../CONTRACT.md`) |
| FR-75 | Machine binding and secret gate | Not built | |
| FR-76 | Job runner model: no desired state | Built | |
| FR-77 | Host facts and a signed hourly health message | Not built | |

## 4. Non-functional requirements

| ID | Requirement | Status |
|---|---|---|
| AG-NFR-01 | No CGO | Built (CI builds with `CGO_ENABLED=0`) |
| AG-NFR-02 | Licences: Apache-2.0, MIT, BSD, ISC, MPL-2.0 unmodified or changes shared | Built (`scripts/licenses.sh check`) |
| AG-NFR-03 | Fail closed; no flag skips a check; no test key compiled in | Built |
| AG-NFR-04 | Supported OS: versions whose vendor still issues security fixes, paid support included (RHEL 7.9 to 10, Rocky 8 to 10, Ubuntu LTS 22.04 to 26.04, Debian 12 and 13, SLES 12 SP5 to 16.1, Windows Server 2016 to 2025) | Not proven: CI runs `ubuntu-latest` and `windows-latest` only |
| AG-NFR-05 | amd64 and arm64 on Linux; amd64 on Windows | Partial: arm64 is built and never run |
| AG-NFR-06 | About 100,000 agents polling every 60 s with jitter | Not tested |

## 5. Known gaps in goss checks

- On Windows `mount` and `kernel-param` are refused; per-user and Store packages are not seen.
- On Windows a service that does not exist counts as not running, so a misspelt name passes `running: false`.
- On Linux the agent passed a gossfile that had a second YAML document after `---`, and one with a misspelt resource key (`servise:`). Reproduced 1 January 2027. Proposed fix: refuse both. **Not decided.**

## 6. Observability requirements (proposed)

None of these is decided or built. Design: [design.md](design.md) section 11.

| ID | Requirement |
|---|---|
| OBS-01 | Every log line about a job carries job id, attempt, lane and type |
| OBS-02 | Logs are kept on Linux and on Windows (a Windows service has no stderr to keep) |
| OBS-03 | Refusals carry a fixed reason code |
| OBS-04 | No payload, parameter, output, secret or `with` value in any log, metric or span |
| OBS-05 | Metrics for jobs, refusals, sync, collectors and updates, with bounded labels |
| OBS-06 | One trace per job attempt, correlated with logs, without changing the signed `job.v1` |
| OBS-07 | The agent opens no listening port for telemetry; export is optional and off by default |
| OBS-08 | A telemetry failure never delays or fails a job or a configuration apply |

## 7. Proposed capability: osquery

Direction raised by the owner, not decided: install the official osquery package
with an app deploy job, and add an `osquery` action that queries `osqueryd`
through `osquery-go`, for process queries and file integrity monitoring.
Design and open questions: [design.md](design.md) section 4.9.
