# v2 agent: software design document

Last updated 1 January 2027. Describes `main` at ceb73bea. Text marked
**Proposed** or **Not built** is not in the code.

## 1. Introduction

### 1.1 Purpose
Describe the v2 single-binary agent and its updater well enough to change them safely.

### 1.2 Scope
`v2/cmd/agent`, `v2/cmd/updater`, `v2/internal/`, and `v2/cmd/jobctl`, which is the
test backend. The services the agent will talk to (config service, job channel,
enrolment) are interfaces here; none is built.

### 1.3 Definitions
| Term | Meaning |
|---|---|
| Job | A signed record (`job.v1`) with a sealed payload |
| Lane | `executor` (one job) or `control` (cancel only today) |
| Action | A kind of work: `shell`, `http`, `run_sql`, `goss` |
| App deploy | A workflow of jobs and steps in a pinned bundle |
| Sync | `POST /v1/agent/sync`, which delivers collector configuration |
| Manifest | Signed list of the files in a configuration set |

### 1.4 References
[requirements.md](requirements.md), [decisions.md](decisions.md),
[../CONTRACT.md](../CONTRACT.md), [../REPORT.md](../REPORT.md), `../schemas/`.

## 2. System overview

### 2.1 Description
`agent` verifies a job, runs it in a child copy of itself and returns a signed,
sealed result. `agent serve` also keeps Fluent Bit, Grafana Alloy and the
OpenTelemetry Collector configured. `updater` replaces the agent binary.

### 2.2 Design goals
1. Nothing runs unless it is signed for this agent, in date and allowed.
2. The path between backend and agent need not be trusted.
3. A job never gets more rights than it asked for.
4. A failing job, collector or update leaves the rest working.
5. One static binary per program, no CGO, Linux and Windows.

### 2.3 Architecture summary
A long-running core holds keys and makes every trust decision. Work happens in a
short-lived child that receives one request on stdin and has a minimal environment.

### 2.4 System context

```mermaid
flowchart LR
  BE["Job backend<br/>(jobctl today)"] -- "job files in inbox" --> AG["agent serve"]
  AG -- "result files in outbox" --> BE
  AG -- "sync over mTLS" --> CS["Config service<br/>(not built)"]
  AG --> COL["Fluent Bit / Alloy / OTel Collector"]
  COL -- "telemetry" --> ING["Ingestion gateway"]
  UP["updater"] --> REPO["Release repository<br/>(folder or HTTPS)"]
  UP --> AG
```

## 3. Architectural design

### 3.1 Architecture

```mermaid
flowchart TB
  subgraph host["Host"]
    subgraph core["agent serve"]
      L1["executor lane"]
      L2["control lane"]
      SY["config sync loop"]
      HK["health file and sweep"]
    end
    CH["agent child<br/>one per job"]
    UP["updater"]
    LK[("agent.lock")]
    ST[("state_dir")]
  end
  L1 -- "request on stdin" --> CH
  L2 -- "cancel" --> L1
  L1 -. "shared" .-> LK
  SY -. "shared while applying" .-> LK
  UP -. "exclusive" .-> LK
  core --> ST
  HK --> UP
```

### 3.2 Components
| Package | Responsibility |
|---|---|
| `envelope`, `canon` | `job.v1`, `job-result.v1`, canonical JSON, Ed25519, HPKE |
| `payload`, `schemas` | Strict payload validation |
| `agent` | Checks, lanes, job directory, child process, cancel, `run_as` |
| `actions`, `actions/{httpx,sqlx,gossx}` | One-time actions |
| `appdeploy/...` | Bundle, manifest, templates, DAG engine, local, Kubernetes and helm actions |
| `configsync` | Poll, verify, apply, roll back, report |
| `updater` | Verify, stage, self-test, swap, watch, roll back |
| `service` | systemd and Windows service control |
| `secret`, `joblog`, `secfile`, `lock`, `proctree`, `health` | Shared safety code |

### 3.3 Technology
Go 1.26; Ed25519, HPKE (X25519, HKDF-SHA256, AES-128-GCM), RFC 8785; goss 0.4.10 as
a library; gonja; go-git; ORAS; client-go and Helm 4; pgx, go-sql-driver/mysql,
go-mssqldb. Licences: [../LICENSES.md](../LICENSES.md).

### 3.4 Job flow

```mermaid
sequenceDiagram
  participant B as Backend
  participant C as Agent core
  participant X as Child
  B->>C: job.v1 file
  C->>C: verify signature, agent, validity, lane
  C->>C: open payload, claim job id and attempt
  C->>C: resolve run_as, validate schema and allowlist
  C->>C: shared lock, check expiry again, job directory
  C->>X: request on stdin
  X-->>C: response on stdout
  C->>C: remove job directory, mask, truncate
  C->>B: signed, sealed job-result.v1
```

## 4. Detailed design

### 4.1 Core and lanes
- **Responsibilities:** verify, serialise, supervise, answer.
- **Inputs:** `*.json` records in `inbox`; `agent.json`.
- **Outputs:** result of the same name in `outbox`, written atomically.
- **Errors:** a record that fails verification or was already taken is deleted with a log line and **no result**. A failure after verification gives a `failed` result.
- **Data:** `Job` (ids, lane, type, tenant, agent, sealed payload, result key, limits, policy, `nbf`, `exp`, signature); `Result` (ids, status, reason, exit code, times, truncated, sealed body, signature).
- **Logic:** section 3.4. Maximum record 5,000,000 bytes; maximum validity 24 h.
- **State:** claim records (replay), cancelled-before-seen records, job locks. Status is `succeeded`, `failed`, `timed_out` or `cancelled`.

### 4.2 Child process and process tree
- **Inputs:** one request on stdin. **Outputs:** one response on stdout; stderr is passed to the agent's stderr.
- **Logic:** own temp directory; timeout, cancel and job end kill the whole tree (cgroup v2, else subreaper on Linux; Job Object on Windows).
- **Errors:** stdin is closed first so output so far returns, then a kill after 10 s.
- **Limit:** without a writable cgroup v2, a job that kills its own executor leaves orphans.

### 4.3 One-time actions
| Action | Inputs | Output and errors |
|---|---|---|
| `shell` | command, dir, env, shell (Windows) | stdout, stderr, exit code |
| `http` | method, URL, headers, body, CA, expectations, extract | status, body (1 MB cap), extracted values |
| `run_sql` | driver, DSN, query, params, caps | rows or rows affected |
| `goss` | gossfile, vars | pass flag and goss JSON report |

State: none between jobs.

### 4.4 App deploy
- **Inputs:** mode (`run` or `plan`), pinned bundle (inline, URL, git, OCI), workflow, params, secrets.
- **Logic:** read workflow YAML first, then render templates into fields; jobs form a DAG and run by layer; steps run in order with retries, timeouts, `when`, `for_each`.
- **Errors:** unknown actions and fields are refused before the first step; a failed job stops later layers.
- **Outputs:** per-step status and named outputs. Plan mode runs no step and shows diffs for `kube-apply` and `helm`.
- **State:** job directory only.

### 4.5 Configuration sync
- **Interface:** `POST /v1/agent/sync` over mTLS; 204 when current.
- **Logic:** verify both manifests, expiry, counters, signatures, exact file match and set hash; then per collector: write beside, validate, switch, reload, health check, else restore last good.
- **Errors:** a refused set is reported and changes nothing; transport errors back off to 15 minutes.
- **State:** `configsync/state.json` (highest version and counter per tenant scope); `.last-good` directory per collector.

```mermaid
stateDiagram-v2
  [*] --> applied
  applied --> applying: new verified set
  applying --> applied: every collector healthy
  applying --> failed: validate, reload or health fails
  applied --> stale: manifest expired
  failed --> applying: new set
  stale --> applied: valid manifest
```

### 4.6 Updater
- **Inputs:** `update.v1`, `updater.json`. **Outputs:** swapped binary, logs.
- **Logic:** open and verify manifest, refuse older or rejected versions, stage, self-test, take exclusive lock, swap, start, watch for 300 s.
- **Errors:** roll back and record the version in `rejected.json`.
- **State:** `journal.json` (survives interruption), `state.json`, `rejected.json`.
- **Gaps:** updates only the agent; nothing runs `updater recover` at boot.

### 4.7 Service control
systemd unit (`Restart=on-failure`, `KillMode=control-group`, `Delegate=yes`) and
Windows service. No resource limits yet.

### 4.8 Not built
Enrolment and renewal, network job source, key rotation and key sets, host facts
and health message, machine binding, encrypted job files, resource limits and
watchdog, collector installation, delivery tooling. Plan: build prompt 10.

### 4.9 osquery (**Proposed**, not decided)
- Install the official osquery package with an app deploy job; add an `osquery` action using `osquery-go` over osqueryd's local socket or named pipe.
- **Inputs:** SQL, row and size caps. **Outputs:** rows. **Errors:** osqueryd absent, timeout, table not allowed.
- **Risks to settle:** the query runs inside `osqueryd`, so cancelling a job may not stop it; tables such as `curl` and `carves` reach off the host, so set `--enable_tables`; file events are off by default; audit-based tables cannot run beside `auditd`; `osquery-go`'s client timeout also bounds socket reads. Read from upstream sources and documentation; nothing was installed or run.
- **Open:** who installs and upgrades osquery; whether FIM events are shipped by a collector or read by query; osquery's licence (Apache-2.0 or GPL-2.0, taken as Apache-2.0).

## 5. Data design
The agent has no database. `run_sql` connects to databases the job names.

```mermaid
erDiagram
  STATE_DIR ||--o{ CLAIM : "job id + attempt"
  STATE_DIR ||--o{ JOBLOCK : "running job"
  STATE_DIR ||--|| SYNC_STATE : "configsync/state.json"
  STATE_DIR ||--|| HEALTH : "health.json"
  SYNC_STATE ||--o{ FILE_VERSION : "tenant/collector/name"
  SYNC_STATE ||--o{ COUNTER : "tenant/group"
```

The updater has its own state directory (section 4.6). Keys on disk are
tenant-scoped, never by agent or group alone. Migration: no version field
strategy exists; any change to a state file must stay readable by the previous
agent, because the updater can roll back. **Proposed** as a rule.

## 6. External interfaces
| Interface | Detail |
|---|---|
| User | Command line: `agent run`, `serve`, `service`, `selftest`, `version` |
| Jobs and results | Files in inbox and outbox |
| Sync | HTTPS with client certificate |
| Updates | Folder or HTTPS repository |
| Job egress | HTTP(S), SQL, git, OCI, Kubernetes API, as the job says |
| Collectors | Config directory; validate, reload and health as commands or HTTP |
| Hardware | None |

The agent listens on no port for jobs or telemetry.

## 7. Security

- **Authentication:** Ed25519 signatures on jobs, configuration, updates (separate keys) and results; mTLS for sync.
- **Authorization:** the job must name this tenant and agent; `allowed_actions` covers jobs and every app deploy step; lanes are enforced; `run_as` never falls back.
- **Data protection:** HPKE for payloads and results; secrets masked; key and config files refused if others can change them.
- **Compliance:** licence scan in CI. Data residency and retention are platform duties.

### Threat model
| Threat | Control | Residual |
|---|---|---|
| Forged or altered job on the path | Signature over canonical JSON | Backend signing key theft |
| Replay | 24 h validity, claim records | Lost state directory reopens the window |
| Payload read on the path | Sealing | Metadata is visible |
| Old or partial configuration | Manifest, counters, exact match | Updates can be withheld |
| Hostile bundle | Hash pin, no links, traversal checks | |
| Job escapes its limits | Tree kill | Two cgroup v1 cases; no CPU or memory limits |
| Job holds root or SYSTEM | `run_as` (Linux), allowlist | `shell` and goss can run any command the account can |
| Lateral movement | No `ssh` or `winrm` | A shell job can use the host's own tools; restrict egress |
| Bad or downgraded release | Release key, hash, version rules, rollback | Release key theft |

The security review fixes of 30 December have not had a second review.

## 8. Performance and scalability
- **Load:** design point about 100,000 agents; one sync per agent per 60 s is about 1,700 requests per second on the config service. Not tested.
- **Per host:** one executor job plus one control job; jitter on first poll; back-off to 15 minutes.
- **Caching:** `204` on an unchanged hash; collectors reload only when their files change.
- **Database:** not applicable.
- **Scaling:** horizontal on the server side; the agent does not grow with fleet size.
- **Size:** agent about 105 to 113 MB, updater about 10 to 11 MB (29 December build).

## 9. Deployment
- **Environments:** developer machine and CI with `jobctl` as backend. No staging or production deployment of v2 is recorded here.
- **CI/CD:** GitHub Actions `v2-*.yml` on Linux and Windows: vet, tests (`-race` on Linux), formatting, licences, README commands, cross-builds.
- **Hosts:** service installed by `agent service install`; no packages or installer yet.
- **Containers:** the agent is a host service; not a Kubernetes agent.

```mermaid
flowchart LR
  PR["Pull request"] --> CI["GitHub Actions<br/>ubuntu + windows"] --> ART["Build artifacts"]
  ART --> REL["Release repository<br/>(signing and publishing not built)"] --> H["Hosts: updater"]
```

## 10. Testing
- **Unit:** beside each package.
- **Integration:** real PostgreSQL, MySQL (Linux), collectors (Linux), kind (Linux), service managers (both).
- **End to end:** `v2/e2e` builds the binaries and drives them with `jobctl`.
- **Quality bar:** no test removed, skipped or weakened to pass; each check reported per OS in `../REPORT.md`. No coverage target.
- **Gaps:** SQL Server, MySQL on Windows, collectors on Windows, arm64, old supported OS versions, scale.

## 11. Observability

### 11.1 Today (read from the code)
| Signal | What exists |
|---|---|
| Logs | JSON (`log/slog`) to stderr from `agent` and `updater`. Fixed fields, masked. Only app deploy events carry `job_id` and `attempt` |
| Metrics | None |
| Traces | None |
| Health | `health.json` every 10 s for the updater; sync request carries state, per-collector health and `uptime_s` |
| Audit | The signed result holds status, exit code and times |

Gaps:
1. The `serve` lines for a completed, failed or refused job carry no job id, and one-time actions emit no job-identified line at all.
2. A Windows service has no stderr, and no file or Event Log sink exists, so logs are lost there (from reading the code; not run).
3. A refused record produces no result, so the log line is the only trace of it.

Everything from 11.2 on is **Proposed** and **Not built**.

### 11.2 Shape

```mermaid
flowchart LR
  C["agent core"] --> J["journald (Linux)"]
  C --> F["rotating log file (Windows)"]
  X["child"] -- "events on stderr" --> C
  C -. "optional OTLP/HTTP on loopback" .-> OC["local OTel Collector or Alloy"]
  U["updater"] --> J
  U --> F
  J --> FB["Fluent Bit"]
  F --> FB
  FB --> G["Ingestion gateway"]
  OC --> G
```

The agent uses the pipeline it already configures. It adds no listener and no
second credential.

### 11.3 Logs
- Common fields: `time`, `level`, `msg` (phase), `scope`, `component`, `version`, and for jobs `job_id`, `attempt`, `lane`, `type`, `action`, `status`, `duration_ms`, `trace_id`.
- One `started` and one terminal line per job, from the core, for every job type.
- `reason_code` on refusals from a fixed list: `bad_signature`, `wrong_agent`, `expired`, `too_long`, `wrong_lane`, `unknown_key`, `bad_payload`, `not_allowed`, `replayed`. Identifiers from a record that failed signature checks are not logged as fields.
- Windows: a log file under `state_dir`, size and count capped, same permission checks as other files. Refusals also to the Event Log.
- `agent.json`: `log.level`, `log.file`, `log.max_mb`, `log.files`.
- Delivery: a platform-owned Fluent Bit file in the shared (`*`) configuration scope tails the agent and updater logs.

### 11.4 Metrics
Names use the `imas_agent_` prefix.

| Metric | Type | Labels |
|---|---|---|
| `jobs_total` | counter | `type`, `action`, `status` |
| `job_duration_seconds` | histogram | `type`, `action` |
| `job_refusals_total` | counter | `reason_code` |
| `job_lock_wait_seconds` | histogram | |
| `sync_requests_total` | counter | `outcome` |
| `sync_last_success_timestamp_seconds` | gauge | |
| `config_apply_total` | counter | `collector`, `outcome` |
| `collector_healthy` | gauge | `collector` |
| `update_total` | counter | `outcome` |
| `sweep_leftovers_total` | counter | |
| `process_resident_memory_bytes`, `process_open_handles` | gauge | |

Label values come from fixed lists. Job id, step name, URL, host name in a URL and
error text are never labels. Host identity is a resource attribute; the tenant is
set by the gateway from the credential.

### 11.5 Traces
- One trace per job attempt. `trace_id` = first 16 bytes of SHA-256 over canonical JSON of tenant, agent id, job id and attempt, so the backend can compute it and `job.v1` is unchanged.
- Spans: `job` > `verify`, `lock_wait`, `execute` > (`appdeploy.job` > `appdeploy.step`), `seal_result`. Separate traces for a sync apply and for an update.
- The child reports step timings to the core; only the core exports, so a child needs no network or credential for telemetry.
- Attributes are an allowlist: ids, type, action, status, counts, durations. Workflow job and step names are included, as they are in today's logs.
- Sampling: all failed jobs and updates; a configurable share of the rest.

### 11.6 Export, failure and alerts
- `agent.json`: `telemetry.otlp_endpoint` (loopback only), `metrics`, `traces`; all off by default.
- Bounded in-memory queue; drop and count when full; never block a job, apply or update.
- Library: OpenTelemetry Go SDK (Apache-2.0); its module graph goes through the licence check.
- Alerts to define on the platform side: no successful sync for 15 minutes; collector unhealthy for 10 minutes; any update rollback; refusals above a baseline; missing hourly health message (needs FR-77).

### 11.7 Open questions
1. Is OTLP to a local collector acceptable, or logs only (with metrics derived from them)? Logs only is smaller.
2. Hosts with only Fluent Bit: ship no traces, or add an OTLP input to Fluent Bit?
3. Which category and tenant topic should the agent's own telemetry use, and who may read it?
4. Retention and volume at 100,000 agents.

## 12. Appendices

### Glossary
See 1.3.

### Change history
| Version | Date | Author | Changes |
|---|---|---|---|
| 0.1 | 2027-01-01 | Drafted with Claude | First version from the code and project notes; observability and osquery proposed |
