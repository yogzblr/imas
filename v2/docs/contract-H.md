# Stream H: host safety and hardening

Choices where `BUILD-2.md` is silent, and what the first values are.

## Proxy

`agent.json` (and `updater.json`) take `proxy`:

```json
"proxy": {"url": "http://proxy.example:3128", "no_proxy": "internal.example,10.0.0.0/8",
          "credentials_file": "proxy.cred", "ca_file": "proxy-ca.pem"}
```

- No `proxy` means no proxy. The environment (`HTTPS_PROXY` and so on) is never
  read by the sync client or the updater; before this stream Go's default was
  also none for sync, and the updater used the environment.
- The URL holds no credentials (refused). `credentials_file` is one line,
  `user:password`, read on every use and required to be private (`secfile`).
  Basic authentication only; NTLM and Kerberos proxies are not supported.
- `ca_file` is accepted **only when `url` is `https://`**; with an `http://`
  proxy a `ca_file` is a configuration error (the agent refuses the file, and
  `Load` refuses the setting). Go checks an https proxy's certificate against
  the transport's own roots, so the bundle is **added to the roots of that
  transport**. For the sync client, whose roots are otherwise exactly the one
  pinned CA, this widens trust: any certificate signed by a CA in `ca_file` is
  then also accepted for the sync server, not only for the proxy. The risk is
  that whoever controls that CA (or the proxy's key, if it is a self-signed
  proxy certificate used as the CA) can impersonate the sync server to the
  agent and feed it configuration; the signature check on configuration files
  still holds, so the attacker could withhold or replay (counters block
  rollback) but not forge it. Keep `ca_file` to a CA that is used for the proxy
  alone, and prefer a proxy certificate that chains to the pinned CA, in which
  case no `ca_file` is needed. Without `ca_file`, or with an http proxy, or
  without a proxy, the pool is exactly the pinned one. Tests: `internal/proxy`
  `roots_test.go`, one for each case.
- Loopback hosts are never proxied (`golang.org/x/net/http/httpproxy`).
- Jobs: the executor child gets `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` (both
  cases) and nothing else from the agent. The URL in the child's environment
  holds the password, as the variables need; it is visible to the job's own
  user and root. The core replaces the password, `user:password` and the URL
  with credentials in everything that leaves the job: the result's stdout,
  stderr, error text and structured output (JSON, with its escaped forms), and
  the child's own stderr, which the agent copies line by line through the same
  masker to its log. If masking left the structured output invalid it is dropped
  and the job fails. The sync loop's log and `agent serve`'s log have a masker
  that knows the credentials too. A job that cannot get its proxy credentials
  fails before it runs.
- The updater uses the proxy for the repository download.

## Sync isolation

- `configsync.RunWatched` reports progress through `beat(maxQuiet)`; the
  supervisor (`internal/agent/supervise.go`) recovers a panic, and cancels and
  restarts a loop that is silent longer than it said. Back-off 1 s doubling to
  5 min, reset after a run of 10 min. A loop that returns an error (its
  settings cannot be used) is not restarted.
- A cancelled loop that is stuck in code that ignores its context is left
  behind, not waited for.
- Jobs run on other goroutines and are not touched by a restart.
- A set whose apply failed is recorded as `failed_hash` in the sync state and
  is not tried again until the server sends another hash, also after a
  restart. A rejected response (signature, expiry) is not a failed set and is
  still judged afresh.

## Resource limits: first values

`agent.json` `limits` (absent means these):

| Setting | Value |
|---|---|
| `service_memory_bytes` | 1 GiB |
| `service_tasks` | 1024 |
| `service_cpu_percent` | 200 (two CPUs) |
| `job_memory_bytes` | 768 MiB |
| `job_tasks` | 512 |
| `job_cpu_percent` | 100 |
| `jobs_tmpfs_bytes` | 256 MiB |
| `watchdog_rss_bytes` | 256 MiB |
| `watchdog_handles` | 4096 |
| `watchdog_sustain_seconds` | 300 |

A value of 0 switches that limit off. The job values must be below the service
values (the agent refuses the file otherwise), so that a job is stopped by its
own limit and never by the core's.

- The job envelope (`job.v1`) has only `timeout_seconds`. "Limits from the job
  envelope" is therefore read as the agent's settings for every executor.
  `job.v1` is unchanged, by decision.
- Linux, systemd unit (written by `agent service install`): `Delegate=yes`,
  `MemoryAccounting`, `TasksAccounting`, `CPUAccounting`, `TasksMax`,
  `CPUQuota`, and `MemoryMax` where systemd is 231 or later **and** the host
  is on the unified (v2) hierarchy; otherwise `MemoryLimit`. So RHEL 7
  (systemd 219, cgroup v1) and RHEL 8 (239, cgroup v1) and SLES 12 (228) get
  `MemoryLimit`; Ubuntu 22.04 and later get `MemoryMax`. `TasksMax` on systemd
  219 exists only where the vendor back-ported it (RHEL 7.4 and later); where
  it is unknown systemd logs and ignores it, and the agent says so (below).
- The service cgroup limit bounds the core and the jobs together. At start the
  agent moves itself into a leaf cgroup `core` (cgroup v2, root) and makes
  each executor's cgroup a sibling, with its own `memory.max`, `pids.max`,
  `cpu.max`, `memory.swap.max=0` and `memory.oom.group=1`.
- cgroup v1: each executor gets a directory in the memory, pids and cpu
  hierarchies (`memory.limit_in_bytes` and `memsw`, `pids.max`,
  `cpu.cfs_quota_us`). Killing still goes through the `/proc` tree.
- Where it cannot be applied (not root, a controller missing, a service started
  by hand without limits) the agent names it in `agent_stats.limits_not_applied`
  (`service_memory`, `job_tasks`, ...). It checks the service limits by reading
  them back from the cgroup at start; it does not assume the unit did it.
- Windows: the agent puts itself into a Job Object with the service limits at
  start (job memory, active processes, CPU hard cap, as a share of one
  processor turned into a share of the machine). Each executor gets a nested
  Job Object with the job limits, plus kill-on-close as before. Nested Job
  Objects need Windows 8 / Server 2012 or later; every supported server is.
- The updater is a one-shot command, not a service in this repository.
  Limits for an updater service come with stream D, which installs it;
  `service.Spec.Limits` already carries them.

## Soft watchdog

Every 10 s the agent reads its resident set and handle count. If either is
over its threshold for `watchdog_sustain_seconds`, the agent takes the
agent lock exclusively, which waits for every running job and keeps new ones
out (the lock's gate), then records `watchdog`, stops its goroutines and
returns `ErrWatchdog`, so the process exits with status 1. systemd restarts
it (`Restart=on-failure`); on Windows the service is installed with recovery
actions also for non-crash failures. The sync apply also holds the lock shared,
so a restart never lands in the middle of an apply.

## Self-report (`agent_stats`)

Always sent, in full: `uptime_s`, `restarts`, `last_exit`, `rss_bytes`,
`handles`; `last_exit` is JSON `null` on the first start ever.
`restarts` and the reason live in `agent-stats.json` next to the lock file,
written atomically.

- `stop`: the service manager ended the agent cleanly.
- `crash`: the file says the last run was still running and gave no reason,
  or it could not be read.
- `watchdog`: the soft watchdog.
- `update`: the updater writes a note (`exit-note`, beside the lock file)
  before it stops the service, both for an update and for a rollback.
- `limit`: systemd runs `agent exit-note` (`ExecStopPost`), which writes a
  `limit` note when `$SERVICE_RESULT` is `oom-kill` or `resources`. On
  Windows a kill by the Job Object limit cannot be told from a crash and is
  reported as `crash`.
- Which systemd can tell a kill by the service memory limit:

  | systemd | `$SERVICE_RESULT` in ExecStopPost | exit-note writes | kill by the limit is reported as |
  |---|---|---|---|
  | before 232 (RHEL 7's 219, SLES 12's 228) | not set | `undetectable` | `crash` |
  | 232 to 242 (RHEL 8's 239, Ubuntu 18.04's 237) | set, but an OOM kill is `signal` | `undetectable` for `signal` | `crash` |
  | 243 and later (Ubuntu 22.04's 249) | `oom-kill` | `limit` | `limit` |

  Where it cannot tell, `agent_stats.problems` carries
  `limit_exit_undetectable` on every later report, and the agent does not claim
  `limit`. No other signal works on those hosts: a parent cgroup's OOM
  counters can include kills in its children (a job that was killed for its own
  limit), and the RHEL 7 kernel (3.10) has no `oom_kill` counter. Any
  `signal` ending, not only an OOM kill, sets the marker on 232 to 242.
  `resources` is taken as `limit` as well.
- A note is `{reason, at, boot, no_verdict}` and is used once. It counts only
  if it is from this boot, not older than 10 minutes and not from the future,
  and only for endings it can explain (`update` for a stop or a stop that had
  to be killed, `limit` for a crash; never over `watchdog`). Notes are ranked
  `update` over `limit` over `undetectable`, and a fresh note is never replaced
  by a weaker one: on systemd 219 the updater writes `update`, then
  `exit-note` runs with no verdict, and the note stays `update` with
  `no_verdict` set, so the next start reports `last_exit` `update` and still
  reports `limit_exit_undetectable`. A stale note is replaced. The updater
  deletes its note when the stop fails; a running agent deletes a note older
  than 10 minutes on each health tick; `Begin` deletes whatever it finds. So a
  note left by a stop that did not happen cannot relabel a later crash, except
  one that comes within 10 minutes of it.
- If the soft watchdog must restart the agent and cannot take the agent lock
  (for any reason but the agent stopping), it logs the error once per distinct
  error, tries again at the next tick, and the report says
  `problems: ["watchdog_lock_failed"]`.
- If the stats file cannot be kept (the state directory is not writable) the
  agent logs it, carries on with a tracker that keeps nothing on disk, and the
  report says `problems: ["stats_file"]`; `restarts` and `last_exit` are then
  not reliable.
- RSS is `VmRSS` (Linux) or the working set (Windows); handles are entries in
  `/proc/self/fd` or `GetProcessHandleCount`. Other systems report 0.

## Job files

Every file the agent writes during a job, who reads it, and what is done. The
rule: a file that only an external child process can read (and cannot be
given the data otherwise) may stay clear inside the job directory; a file that
the agent's own process or a linked library reads is kept in memory, or
encrypted with the in-memory key, or deleted right after use.

| File | Who reads it | State | Why |
|---|---|---|---|
| `seen/<job>.<attempt>`, `.cancel`, `joblocks/*`, `.gate`, `.selftest-*` | the agent | clear, **empty** | they carry no content, only their existence |
| `health.json`, `agent-stats.json`, `exit-note`, `configsync/state.json` | the agent, the updater | clear | versions, counts, hashes, no payload or output |
| result in the outbox (`.result-*`, renamed) | the hub | sealed and signed by the result protocol | already encrypted to the result key |
| **gossfile** | the agent's own loader (`internal/actions/gossx/load.go`, which replaces goss's) | **not on disk**: kept in memory | was written to the job directory; the loader reads it from memory now. Test `nodisk_test.go` |
| **repository chart archive** `chart.tgz` | the agent (`loader.LoadArchive`) | **encrypted** with the job key | payload content. Test `chartsealed_test.go` checks the bytes on disk are not the chart and are read back only through `jobcrypt` |
| **repository `index.yaml`** | helm's `LoadIndexFile`, by path, in this process | clear, **deleted right after use** (also when the fetch fails) | a library that reads by path; public repository metadata. Test `cleanup_test.go` |
| **Helm OCI pull** (`RepositoryCache`, `ContentCache`) | helm, in this process, which writes the chart there | clear, **deleted right after the chart is loaded** (also when the pull fails) | helm writes these itself; the agent cannot give helm another place to put them. Test `cleanup_test.go` |
| `registry.json` | helm's registry client | never written: the agent does not log in to registries | |
| PowerShell script of a remote `windows_shell` step | `powershell.exe`, a child | clear in the work directory, deleted when the step ends | only the external program can read it; it is passed by file so that it does not show in a process list |
| files a step writes to a destination (`file`, `template`, `download` temp files) | the job's own target | clear | they are the deliverable of the job: the content has to arrive in clear at its destination |
| extracted **bundle**, `work/`, `tmp/` | both the appdeploy engine (manifests, workflows, templates) **and** the external programs that steps start (scripts, kubectl manifests, values files) | **clear in the job directory, not changed** | see "Not done" below |

Not done, because it needs a large change: the extracted bundle. The bundle
arrives in memory and is unpacked to a directory; the appdeploy engine reads
`manifest.yaml`, workflows and templates from that directory by path, and the
steps run external programs that read the same tree. Splitting what only the
engine reads (and keeping it in memory or sealed) from what the programs read
would mean changing the engine's file access throughout `internal/appdeploy`
(engine, template loader, every action that takes a path), which is a
redesign and not a hardening step. The directory is protected as the rest of
the job directory is: 0700 below a 0711 root that is a size-capped tmpfs on
Linux, a restricted DACL on Windows, swept at start, deleted when the job ends.

The key. `internal/jobcrypt` makes 256 random bits the first time it is used
in a process and keeps them in memory only; they are never written anywhere.
**The key is per process.** The executor child is a new process for every job
(`SelfExecutor`), so in the agent as shipped the key is per job. It is not per
job in code that runs an executor inside the agent process (the tests do), where
one key serves the process. A file written under it cannot be read after the
process exits. Format: a per-file salt, then AES-256-GCM chunks of 64 KiB whose
nonce is the chunk number and whose additional data marks the final chunk, so
that a file cut at a chunk boundary is refused.

Sweep: removes only entries of the jobs root; skips a directory whose job is
running (in this process through `active`, in another through its lock file) or
is being made; removes links without following them; refuses a root that is a
link or not a directory; never touches outbox, claims or results waiting to be
delivered. Tests name each case.

Linux jobs root: `agent service install` writes a systemd mount unit (tmpfs,
`size=<jobs_tmpfs_bytes>`, `mode=0711,nosuid,nodev`) for the jobs directory
and `RequiresMountsFor=` on the service. A mount unit is used rather than
`RuntimeDirectory=`, which has no per-directory size cap, and rather than
`TemporaryFileSystem=`, which needs systemd 238 (not on RHEL 7, RHEL 8 or
SLES 12). Jobs that need more than the cap fail with "no space left on
device". The job directory must be an absolute path that is not `/`.
