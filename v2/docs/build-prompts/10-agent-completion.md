# Build prompt 10: finish the v2 agent

1 January 2027. Covers what is left after pull request 360. The server-side
platform is **not** built here. Nothing below is built; every pass criterion is a
target. Condensed from the original.

Save this file as the plan, open one session in a clone and paste the prompt,
replacing `<path>`. If the session stops, paste it again: it continues from
`v2/progress/run.md`. It stops for you to approve the agent-to-hub contract, to
answer a question no stream can settle, and for you to merge to `main`.

FLAG FOR SECURITY REVIEW: the coordinator merges pull requests into `v2-agent2`
after an automated review, without you. It never merges into `main`.

```
You are the coordinator for finishing the imas v2 agent. You write no product code.
The plan is <path> (build prompt 10).

0. Setup. git fetch origin. If origin/v2-agent2 does not exist, create it from
   origin/main. Put the plan at v2/BUILD-2.md on v2-agent2, commit and push. Add
   v2-agent2 to the push and pull_request branch filters of
   .github/workflows/v2-*.yml, push, and confirm a run starts. If you cannot push
   or read CI, stop and tell me.
1. State. Read v2/progress/run.md if it exists and continue from it. Update and
   push it after every stream, merge, question and wave.
2. Run the waves in order: 1 (streams H, W), 2 (C), 3 (E, J, U, F), 4 (D),
   5 (I2), 6 (R). Streams in a wave run in parallel as background subagents with
   isolation "worktree" (two at a time if the machine is short). Give each: "git
   fetch origin, work on branch v2/<stream> from origin/v2-agent2 (continue it if
   it exists), read v2/BUILD-2.md and run stream <stream>. Use free ports and
   unique names; stop only processes you started. Finish with a draft pull request
   into v2-agent2, the CI result, what is faked or not verified, and questions."
3. Merge gate for each pull request into v2-agent2:
   a. CI green, scripts/licenses.sh check passes, no test removed, skipped or
      weakened.
   b. A new subagent that wrote none of it reviews the diff against the plan.
      Blocking findings go back; after three rounds stop that stream and ask me.
   c. Merge commits, one at a time; CI on v2-agent2 green before the next wave.
4. Stop and ask me (continue independent work) for: a dependency outside the
   allowed licences, a wire change after approval, a stored password or secret, a
   collector with no package for a supported OS, a machine or account you do not
   have, or anything undecided that is hard to reverse.
5. Contract approval: do not merge stream C until you have shown me every route
   and field marked "proposed" and I said yes. Wave 3 waits for it.
6. Wave 6 runs in a new subagent that wrote no code; fix each finding through the
   merge gate, have the reviewer check it, list what is left open.
7. Never push to or merge into main, never force-push, never change branch
   protection or repository secrets. Never report as passing what you did not run.
8. End: a draft pull request from v2-agent2 to main and one table: stream, pull
   request, CI, review result, not verified, open questions, plus stream I2's
   per-requirement table. Then stop.
```

## Rules for every stream

- Read `CLAUDE.md`, `v2/CLAUDE.md`, `v2/BUILD.md`, `v2/CONTRACT.md`, `v2/REPORT.md`
  and this file. Where this file and `BUILD.md` differ, this file wins.
- Fail closed, no bypass flags, no test keys compiled in, no secrets in logs or
  state, no CGO, no import of the old `internal/` packages.
- Licences: Apache-2.0, MIT, BSD, ISC, MPL-2.0 (unmodified).
- Test on Linux and Windows in CI; list what cannot be run as not verified.
- Where this file says nothing, take the narrowest choice and record it in
  `v2/docs/contract-<stream>.md`.
- Each stream ends with a draft pull request, `v2/progress/<stream>.md` and a
  status fragment. Say "ready for review", never "done".
- Supported OS: the table in `v2/docs/requirements.md` AG-NFR-04. RHEL 7.9 has
  kernel 3.10, systemd 219 and cgroup v1: nothing may require cgroup v2 or a newer
  systemd without a working fallback.

## Wave 1: gaps that need no hub

**Stream H, host safety.** (1) `proxy` in `agent.json` (url, no_proxy, credentials
from a file, CA bundle), used by sync, updater and job HTTP; masked; tested with an
authenticating proxy. (2) `recover`, back-off restart and watchdog for the sync
loop; running jobs survive a sync panic; a failed set is not retried until its
hash changes. (3) Memory, task and CPU limits on agent and updater; executors in
their own cgroup or Job Object with limits from the job envelope; settings,
working on systemd 219 and cgroup v1; report what cannot be applied. (4) Soft
watchdog: on sustained breach wait for the lock, record why, exit. (5) Full
`agent_stats`: `uptime_s`, `restarts`, `last_exit` (null, watchdog, limit, update,
crash, stop), `rss_bytes`, `handles`. (6) Jobs root on tmpfs with a cap (Linux),
restricted ACL (Windows); encrypt agent-written files holding payload or output
with a per-job key that never touches disk. Do not change `min_version`.

**Stream W, Windows parity.** `run_as` on Windows inside the Job Object (ask if it
needs a stored password); real collectors on Windows; MySQL on Windows and SQL
Server on both; run tests on linux/arm64; a missing Windows service fails the
goss check.

## Wave 2: stream C, agent-to-hub contract and test hub

Write `v2/docs/agent-hub-api.md` and schemas and `jobctl serve-hub` with fault
injection. Mark each route and field fixed or proposed and stop for approval.

Fixed:
- Hosts `agent.<site>` (mTLS) and `enrol.<site>` (server TLS, CA pinned). Identity
  only from the certificate URI SAN `spiffe://<td>/t/<tenant>/g/<group>/e/<agent_id>`.
- Enrolment: token, hashed fingerprint parts, CSR, X25519 key with proof. Poll
  `GET /v1/enrol/{request_id}` (404 unknown; `issued`, `refused`,
  `decommissioned`); first after 2 s, back off to 10 s, repeat after 10 minutes.
- Certificates live 7 days, renew at two thirds; 30-day grace on `enrol.<site>`.
- `POST /v1/decommission` with `ts` and a signature over SHA-256 of
  `decommission`, agent id and `ts`.
- Jobs: notification carries the job id on a per-agent Centrifuge channel;
  `GET /v1/jobs/pending` every 60 s when down; dedupe on job id plus attempt;
  control types `cancel`, `place-key`.
- Hint channel `cfg:<tenant>:<group>` with `{"hash","spread_s"}` (default 30, cap
  600). `GET /v1/agent/desired-version`: manifest or 204, every 5 to 15 minutes.
- Sync also carries `key_set_versions` and returns `key_sets`; sets `config`,
  `release`, `job`, signed by one offline key.
- `POST /v1/agent/health` hourly, at most 16,384 bytes, 204.

To propose: enrolment and renewal POSTs; job fetch, lease renewal, result post;
Centrifuge authentication; fingerprint and continuity field names.

## Wave 3: network features against the test hub

- **E, enrolment:** enrol, renew, grace, keys (0600 or ACL), binding level
  Reported, and Verified with AWS, Azure or GCP identity documents; key-set
  rollover; `agent decommission`; token from file or environment only.
- **J, job channel:** Centrifuge client (MIT), poll, fetch, lease, result retry
  across restarts, cancel, `place-key` without losing collector data, hint; pickup
  within 10 s; inbox stays with the same checks.
- **U, updater:** desired version over mTLS, download through the proxy, update
  and roll back itself and the agent; keep self-test, lock, 5-minute commit,
  rejected list; release keys by key set.
- **F, facts and health:** os, arch, platform and version, kernel, hostname,
  virtualisation, CPU, memory, cloud, gpu; no machine ids, IPs or process lists.
  Signed (RFC 8785), integers only, at most 16 disks, first after 0 to 300 s then
  hourly with 10% jitter; takes no lock. gopsutil v4.

## Wave 4: stream D, delivery

`agentctl` (`install`, `status`, `upgrade`, `uninstall`, re-runnable) with tokens
from file or environment only; services, pinned CA and offline key, enrolment;
optional signed collector packages (fail closed; Fluent Bit retries without limit,
filesystem buffering); uninstall decommissions and continues on failure; preflight
refuses unsupported OS; record collector package versions per OS; deb, rpm, image,
install script, Ansible playbook (secrets from Vault, output suppressed).

## Wave 5: stream I2, integration

Everything end to end on Linux and Windows against the test hub, behind a proxy,
across restarts and outages, on every supported OS (real VMs for RHEL 7.9, SLES,
Windows Server). Update README, CONTRACT, REPORT with a per-requirement table.
Name everything not run.

## Wave 6: stream R, security review

Review `v2/`, above all enrolment, keys, `run_as`, updater, installer and proxy
credentials, and that the 30 December fixes hold. A failing test per finding; no
product code changes.

## Not in this plan

`probe`, the hub, and removal of the old NATS-based code.
