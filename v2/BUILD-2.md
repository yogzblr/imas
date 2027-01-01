# Build prompt 10: finish the v2 agent

1 January 2027. Covers what is left of the agent side after pull request 360 (`main` at ceb73bea). The hub (Envoy, APISIX, Vector, AutoMQ, key service, config-api, enrolment signer, job gateway) is **not** built here. Nothing below is built; every pass criterion is a target.

## How to use: one prompt runs everything

Open one Claude Code session in a clone of `yogzblr/imas` and paste the prompt below. Replace `<path>` with where you saved this file. If the session stops or is cut off, paste the same prompt again: it continues from `v2/progress/run.md`.

It stops for you in only three cases: to approve the agent-to-hub contract, to answer a question no stream can settle, and at the end, for you to merge to `main`.

FLAG FOR SECURITY REVIEW: the coordinator merges pull requests into `v2-agent2` after an automated review, without you. It never merges into `main`.

```
You are the coordinator for finishing the imas v2 agent. You write no product code.
The plan is 10-v2-agent-completion.md (build prompt 10).

0. Setup. git fetch origin. If origin/v2-agent2 does not exist, create it from
   origin/main. Put the plan at v2/BUILD-2.md on v2-agent2 (replace an older copy),
   commit and push. CI does not run for this branch yet: add v2-agent2 to the
   push and pull_request branch filters of the .github/workflows/v2-*.yml files,
   commit, push, and confirm a run starts. If you cannot push or read CI, stop
   and tell me.
1. State. Read v2/progress/run.md if it exists and continue from it, reusing
   existing v2/<stream> branches and pull requests. Update and push it after every
   stream, merge, question and wave.
2. Run the waves of v2/BUILD-2.md in order: 1 (streams H, W), 2 (C), 3 (E, J, U, F),
   4 (D), 5 (I2), 6 (R). Streams in the same wave run in parallel as background
   subagents with isolation "worktree". If the machine runs short, run two at a
   time. Give each subagent this: "git fetch origin, work on branch v2/<stream>
   from origin/v2-agent2 (continue it if it exists), read v2/BUILD-2.md and run
   stream <stream>. Use free ports and unique names; stop only processes you
   started. Finish with a draft pull request into v2-agent2, the CI result, what
   is faked or not verified, and your questions."
3. Merge gate, for each pull request into v2-agent2:
   a. CI is green, scripts/licenses.sh check passes, and no test was removed,
      skipped or weakened to get there.
   b. A new subagent that wrote none of it reviews the diff against the plan and
      its rules. Blocking findings go back to the stream; at most three rounds,
      then stop that stream and ask me.
   c. Merge with a merge commit, one pull request at a time, updating the others
      on the new base and re-running CI. After a wave, CI on v2-agent2 must be
      green before the next wave starts.
4. Stop and ask me, and continue all work that does not depend on the answer, when:
   a stream needs a new dependency outside the allowed licences, a change to the
   wire format after approval, a stored password or other secret, a collector
   with no package for a supported OS, a machine or cloud account you do not
   have, or anything the plan leaves undecided that is hard to reverse.
5. Contract approval. After stream C passes a and b, do not merge it. Show me
   every route and field marked "proposed", in one list, and wait for my yes.
   Wave 3 does not start before it.
6. Security review. Wave 6 runs in a new subagent that wrote no code. For each
   finding, a separate subagent fixes it through the merge gate, then the
   reviewer checks the fix. List anything left open.
7. Never push to main, never merge into main, never force-push, never change
   branch protection or repository secrets. Never report something as passing
   that you did not run.
8. End: open a draft pull request from v2-agent2 to main and give me one table:
   stream, pull request, CI, review result, what was not verified, open
   questions. Include the per-requirement table from stream I2. Then stop.
```

---

## Rules for every stream

- Read `CLAUDE.md`, `v2/CLAUDE.md`, `v2/BUILD.md`, `v2/CONTRACT.md`, `v2/REPORT.md` and this file first. Where this file and `BUILD.md` differ, this file wins.
- All rules of `v2/BUILD.md` "Rules that hold throughout" apply: fail closed, no bypass flags, no test keys compiled in, no secrets in logs or state, no CGO, no import of the old `internal/` packages.
- Licences: Apache-2.0, MIT, BSD, ISC, MPL-2.0 (unmodified). Run `scripts/licenses.sh check`.
- Every feature is tested on Linux **and** Windows in CI. What cannot be run is listed by name as not verified.
- Where this file says nothing, take the narrowest choice and record it in `v2/docs/contract-<stream>.md`.
- Change only files your stream needs. If two parallel streams need the same file, make the smallest edit and say so in the pull request.
- Each stream ends with a draft pull request into `v2-agent2`, `v2/progress/<stream>.md` and a status fragment under `docs/status/days/`. Say "ready for review", never "done".

## Supported operating systems (decision 167, 1 January 2027)

A version is supported while its vendor still issues security fixes, paid extended support included. amd64 and arm64.

| Family | Supported | Conditions and end dates |
|---|---|---|
| RHEL | 7.9, 8, 9, 10 | 7.9 needs Red Hat ELS (ends 31 May 2029) |
| Rocky Linux | 8, 9, 10 | 8 ends May 2029 |
| Ubuntu LTS | 22.04, 24.04, 26.04 | 22.04 standard support ends May 2027, then Ubuntu Pro |
| Debian | 12, 13 | 12 is on LTS until 30 June 2028 |
| SLES | 12 SP5, 15 SP5, SP6, SP7, 16.0, 16.1 | 12 SP5, 15 SP5 and SP6 need LTSS; 12 SP5 ends 31 October 2027, 15 SP5 31 December 2027 |
| Windows Server | 2016, 2019, 2022, 2025 | 2016 needs paid ESU after 12 January 2027 |

The oldest hosts set the floor: RHEL 7.9 has kernel 3.10, systemd 219 and cgroup v1. Nothing may require cgroup v2 or a newer systemd without a working fallback. Check each host's real kernel, systemd and C library versions; do not assume them.

## Wave 1: close the gaps that need no hub

### Stream H: host safety and hardening

1. **Proxy.** The config sync client (`internal/configsync/run.go`, `newClient`) sets no proxy, and `internal/agent/env.go` passes none to jobs. Add `proxy` to `agent.json`: `url`, `no_proxy`, optional basic-auth credentials read from a file, optional CA bundle. Use it for sync, for the updater, and for job HTTP actions (pass only the proxy variables to the child). Without the setting, use none. Credentials are masked everywhere. Test with a local authenticating proxy.
2. **Sync isolation.** `configsync.Run` is a goroutine in `internal/agent/serve.go` with no `recover`. Add recover, restart with back-off, and a watchdog that restarts a sync loop that has stopped making progress. Running jobs must survive a panic in sync. A set that failed is not retried until its hash changes.
3. **Resource limits.** systemd units for agent and updater: `MemoryMax`, `TasksMax`, `CPUQuota`. Windows: a Job Object for the service process. Executors run in their own cgroup or Job Object with limits from the job envelope, so the core's limit never kills a job. Make the values settings and record the first values. It must work on the oldest supported hosts: on systemd 219 use the directives it has (for example `MemoryLimit`), on cgroup v1 limit executors too, and where a limit cannot be applied, report it in the self-report and do not claim it.
4. **Soft watchdog.** On a sustained breach of a lower memory or handle threshold, wait until no job holds the shared lock, record the reason, exit, and let the service manager restart.
5. **Self-report.** Send `agent_stats` in full: `uptime_s`, `restarts` (kept on disk), `last_exit` (null, `watchdog`, `limit`, `update`, `crash`, `stop`), `rss_bytes`, `handles`.
6. **Job files.** Linux: jobs root on tmpfs with a size cap (`RuntimeDirectory=`, or a mount unit where systemd cannot cap it). Windows: restricted ACL. List every file the agent writes during a job. Encrypt, with a per-job key that never touches disk, every file the agent writes that holds payload or output content; files an external tool must read stay clear inside the job directory. Check the sweep against these cases: skips running and unreported jobs, follows no link, never leaves the root.

Do not change `min_version` behaviour in the updater.

### Stream W: Windows parity

1. `run_as` on Windows (`internal/agent/proc_windows.go` refuses it today): the named account, inside the Job Object, job directory readable by that account only; a failed switch fails the job with `invalid_user` or `user_switch_failed` and nothing runs. Say how the account's logon is obtained and stop to ask if it needs a stored password.
2. Real Fluent Bit, Alloy and OpenTelemetry Collector on Windows: apply, invalid set, rollback (pinned versions, SHA-256 checked).
3. `run_sql` on Windows against MySQL; SQL Server on both systems.
4. Run the test suite on linux/arm64, not only build it.
5. Review the goss gaps in `CONTRACT.md` (`mount`, `kernel-param`, per-user and Store packages, a misspelt service passing `running: false`). Fix the last: a missing service must fail the check.

## Wave 2: stream C, the agent-to-hub contract and a test hub

The design has record formats but not every HTTP route between agent and hub. Write `v2/docs/agent-hub-api.md` and JSON Schemas, then extend `jobctl` with a local test hub (`jobctl serve-hub`) that implements every route with faults to inject. No product code in the agent. Mark each route or field **fixed** (given below) or **proposed**, and stop for approval.

Fixed:

- Hosts: `agent.<site>` (mTLS with the agent certificate) and `enrol.<site>` (server TLS only, CA pinned at install). Identity on mTLS routes comes only from the certificate URI SAN `spiffe://<td>/t/<tenant>/g/<group>/e/<agent_id>`.
- Enrolment: the agent sends an enrolment JWT, a machine fingerprint (hashed parts: machine id, hardware UUID, cloud instance id where present), a CSR, and an X25519 key with a proof signed by the CSR key. It polls `GET /v1/enrol/{request_id}`: 404 while unknown; result `issued`, `refused` (with a reason) or `decommissioned`. First poll after 2 s, backing off to 10 s; repeat the request after 10 minutes.
- Certificates live 7 days and renew at two thirds, signed with the current key. An expired one may renew for 30 days on `enrol.<site>`. Keep the previous encryption key until the next renewal.
- Decommission: `POST /v1/decommission`, with `ts` and a signature over SHA-256 of `decommission`, agent id and `ts`.
- Jobs: pickup by notification on a per-agent Centrifuge channel carrying the job id only; `GET /v1/jobs/pending` every 60 s when the channel is down, returning both lanes. Records are `job.v1` and `job-result.v1` (at most 5,000,000 bytes, result signed with the certificate key). Dedupe on job id plus attempt. Control lane types: `cancel`, `place-key`.
- Config hint: channel `cfg:<tenant>:<group>`, `{"hash","spread_s"}`; wait a random 0 to `spread_s` s (default 30, cap 600), then sync. The 60 s poll stays.
- Updates: `GET /v1/agent/desired-version` returns `update-manifest.v1` or 204; poll every 5 to 15 minutes with jitter.
- Sync: `POST /v1/agent/sync` also carries `key_set_versions` and returns `key_sets` when newer. A key set (`config`, `release`, `job`) has `version`, `keys`, `signed_by`, `signature` by one offline key pinned at install.
- Health: `POST /v1/agent/health` hourly, body at most 16,384 bytes, 204 on success.

To propose: the enrolment and renewal POST routes; job fetch, lease renewal and result posting; Centrifuge connection authentication; field names for the fingerprint parts and the continuity value in sync.

## Wave 3: network features, against the test hub

### Stream E: enrolment and identity

Enrol, renew, grace renewal, key generation and storage (0600 or restricted ACL), machine binding at level Reported, and at level Verified where AWS, Azure or GCP give a signed instance identity document (server nonce). Fingerprint parts and the rolling continuity value on every sync. Key-set verification and rollover. `agent decommission`. The enrolment token is read from a file or environment variable, never an argument.

### Stream J: job channel

Centrifuge client (MIT), pending poll, fetch, lease renewal, result upload with retry that survives a restart, both lanes, cancel, `place-key` (write a rotated group JWT for the collectors without losing buffered data: Fluent Bit and Alloy drop data on a rejected key), config hint. The file inbox stays for local testing and applies the same checks. Pickup within 10 s with the channel up.

### Stream U: updater

Fetch the desired version over mTLS, download from the repository through the proxy, update the updater itself as well as the agent, roll back either, and report failures. Keep the self-test, the exclusive lock, the 5-minute commit and the rejected list. Release keys roll over by key set.

### Stream F: facts and health

Facts: `os`, `arch`, `platform`, `platform_family`, `platform_version`, `kernel_version`, `hostname`, `virtualization_system`, `virtualization_role`, `cpu_model`, `cpu_logical`, `cpu_physical`, `mem_total_bytes`, `cloud`, `gpu`. No machine id, UUID, instance id, IP address or process list. Health message with `facts_hash`, host and core usage, at most 16 disks, integers only, signed over canonical JSON (RFC 8785). First send 0 to 300 s after start, then hourly with 10% jitter; keep only the latest unsent message. Metadata probes time out at 2 s, GPU tool at 5 s. Use gopsutil v4. The task takes no lock and cannot block jobs or sync.

## Wave 4: stream D, delivery

1. `agentctl` (Go), Linux and Windows: `install`, `status`, `upgrade`, `uninstall`, safe to re-run. Inputs: config service URL, package repository URL, proxy, enrolment token and group JWT from file or environment only.
2. Install the agent and updater as services, place the enrolment CA and the offline public key, enrol.
3. On request install Fluent Bit, OpenTelemetry Collector and Alloy from the repository, verifying signatures against a pinned key; fail closed. Place each default config; Fluent Bit retries without limit with filesystem buffering.
4. `uninstall` sends the decommission request and continues if it fails.
5. Preflight enforces the supported-operating-systems table above from a data file, and refuses an older host with a clear message. A paid-support condition is a warning, not a refusal.
6. For every supported OS, record which Fluent Bit, OpenTelemetry Collector and Alloy versions have a package that installs and runs there. Where there is none, say so and stop to ask.
7. deb and rpm packages, a container image, an install script, and an Ansible playbook for Linux and Windows (WinRM) with secrets from Vault and output suppressed.

## Wave 5: stream I2, integration

Run everything end to end on Linux and Windows against the test hub: install, enrol, sync, jobs on both lanes, cancel, key placement, renewal, grace renewal, update of both binaries with rollback, health, uninstall; behind a proxy; across restarts and hub outages. Run install, job, update and uninstall on every OS in the table. RHEL 7.9, SLES and the Windows Server versions need real virtual machines, because a container shares the runner's kernel; list any OS you could not run as not verified and say what access you need. Update `README.md`, `CONTRACT.md`, `REPORT.md` with a table per requirement: FR-17 to FR-24, FR-28 to FR-34, FR-54 to FR-59, FR-61, FR-63, FR-69 to FR-77. Name everything not run.

## Wave 6: stream R, security review

A session that wrote none of the code. Review `v2/` with attention to enrolment, key handling, `run_as`, the updater, the installer and proxy credentials, and check that the 30 December fixes hold. Report findings with a failing test for each. Change no product code.

## Not in this plan

`probe` (whether it is still needed is not decided), the hub, and removal of the old NATS-based code.
