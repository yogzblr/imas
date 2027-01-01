# v2 agent: decisions

Decisions that shape the agent, numbered in the platform's sequence so the numbers
match other documents. "Built" means the decided behaviour is on `main`. Detail of
platform-side consequences is not repeated here.

| # | Date | Decision | Built |
|---|---|---|---|
| 70 | 27 Nov 2026 | One Go agent; config sync is a module outside the job lanes; no OpAMP | Yes |
| 71 | 27 Nov | Agent core, executors and a separate updater (executors amended by 159) | Yes |
| 72 | 27 Nov | Job channel with Centrifuge notification and Kafka results (amended by 114, 140, 148) | No |
| 73 | 27 Nov | One enrolment flow, server-assigned agent id, certificate identity | No |
| 75 | 27 Nov | Updater: signed manifest, health marker, rollback | Partly |
| 76 | 27 Nov | Control frame on stdin, per-job directory, encrypted job files | Partly: no encryption |
| 83 | 28 Nov | Alloy configured by the agent; Kubernetes sources out of scope | Yes |
| 90 | 28 Nov | Signed configuration, sealed job payloads and results, no secrets in configuration | Yes, agent side |
| 113 | 6 Dec | DMZ is untrusted: agent signs results | Yes |
| 128 | 7 Dec | Signed configuration manifest with counter and expiry | Yes |
| 133 | 7 Dec | Windows parity with Linux | Partly |
| 140 | 9 Dec | Signed cancel of a running job | Yes |
| 141 | 9 Dec | `run_as`; never fall back to the agent's own rights | Linux only |
| 142 | 9 Dec | Updater self-test and job lock | Yes |
| 143 | 9 Dec | Resource limits, soft watchdog, self-report | No (uptime only) |
| 145 | 9 Dec | Uninstall sends a signed decommission request | No |
| 148 | 9 Dec | One executor job and one control job at a time | Yes |
| 149 to 151 | 13 Dec | Machine binding and secret gate | No |
| 152 | 13 Dec | Job temp variables point into the job directory; sweep leftovers | Yes |
| 153 | 13 Dec | Job-runner model, no desired state | Yes |
| 154, 155 | 13 Dec | Host facts, labels, signed hourly health message | No |
| 156 | 29 Dec | App deploy workflow as a job | Yes |
| 157 | 29 Dec | One-time shell, SQL and HTTP jobs | Yes |
| 158 | 29 Dec | goss validation | Yes |
| 159 | 29 Dec | One agent binary that starts itself per job; updater separate | Yes |
| 160 | 29 Dec | BSD, ISC and MPL-2.0 allowed in the agent | Yes |
| 161 | 29 Dec | Collector configuration stays on the sync API | Yes |
| 162 | 29 Dec | appdeploy written from scratch in the agent | Yes |
| 163 | 30 Dec | `ssh` and `winrm` removed | Yes |
| 164 | 31 Dec | `when` and `for_each` replace template blocks | Yes |
| 165 | 31 Dec | Security review rules (FR-74) | Yes |
| 166 | 31 Dec | goss on Windows: service, package, port, registry, features, without forking goss | Yes |
| 167 | 1 Jan 2027 | Supported OS: whatever the vendor still patches, paid support included | Not proven |

## Open: not decided

| Item | State |
|---|---|
| Keep `probe`, or drop it now that one-time actions exist | Proposed to drop, not decided |
| Replace goss with syver | Evaluated 1 January 2027. Recommendation: keep goss v0.4.10 (syver's library API is internal since v0.20.0 and it needs Go 1.27) |
| Refuse a second YAML document and unknown resource keys in gossfiles | Proposed |
| osquery: official package by app deploy, `osquery` action with `osquery-go` | Raised by the owner, not decided. An earlier idea of SQLite virtual tables inside the agent is set aside |
| Observability design (design.md section 11) | Proposed |
| Limit which users `run_as` may name; goss can run commands | Not decided (decision 165 follow-up) |
| `min_version`: "installed must be at least" (code) or "refuse a version below" (requirement) | Wording to settle |
