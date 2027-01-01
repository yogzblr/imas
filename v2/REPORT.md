# v2 build report

> **Note, 30 December 2026.** The `ssh` and `winrm` actions, their tests, the
> libraries `masterzen/winrm` and `pkg/sftp`, the example in `examples/D` and the
> `v2 stream D` workflow have since been removed: the agent ships no tool for
> reaching other hosts. `windows_shell` stays. Everything below records the
> earlier build as it was, so it still describes `ssh` and `winrm`.

**Ready for security review.** Not ready to merge without it. Status of the
combined build (streams 0 and A to I) on 29 December 2026.

## CI runs

All on [pull request 350](https://github.com/yogzblr/imas/pull/350), at commit b17c5f3c, the last that changed code; all of the `v2` workflows
passed. The repository-wide `CI` workflow failed there on
`uat/hub/dmz` `TestCheckEnrollBurstFollowsEnvoys`, which this branch does not
touch: `check.sh` times with the wall clock, the runner's stepped back, and it
printed `0.-1s`. Linux is
`ubuntu-latest`, Windows `windows-latest`.

| Workflow | What it runs | Run |
|---|---|---|
| v2 agent | vet, all tests (`-race` on Linux), hardware-fault sweep, README commands, licences, builds | [52656072823](https://github.com/yogzblr/imas/actions/runs/52656072823) |
| v2 stream A | service, `run_as`, update against systemd and the Windows service manager | [52656072667](https://github.com/yogzblr/imas/actions/runs/52656072667) |
| v2 stream D | `ssh`/`sudo` against sshd; `winrm`, `become`, `windows_shell` on the runner | [52656072710](https://github.com/yogzblr/imas/actions/runs/52656072710) |
| v2 stream E | Kubernetes actions and `helm` against `kind` | [52656072707](https://github.com/yogzblr/imas/actions/runs/52656072707) |
| v2 stream F | real Fluent Bit 5.2.2, Alloy 1.23.0, OpenTelemetry Collector 0.167.0 | [52656072871](https://github.com/yogzblr/imas/actions/runs/52656072871) |
| v2 updater | updater packages and check 9 | [52656072657](https://github.com/yogzblr/imas/actions/runs/52656072657) |
| v2 appdeploy | engine and local actions | [52656072683](https://github.com/yogzblr/imas/actions/runs/52656072683) |

## Checks (`BUILD.md`)

"Pass" means a test on that system passed in the runs above.

| # | Check | Linux | Windows | Notes |
|---|---|---|---|---|
| 1 | shell | pass | pass | |
| 1 | run_as | pass | pass (LocalSystem, local account) | S4U logon, CI job `run_as as LocalSystem`; see `progress/W.md` |
| 1 | http | pass | pass | |
| 1 | run_sql, PostgreSQL | pass | pass | real server |
| 1 | run_sql, MySQL | pass | pass | MySQL installed on the runner for the job; see `progress/W.md` |
| 1 | run_sql, SQL Server | pass (container, amd64) | pass (Express) | see `progress/W.md` |
| 1 | goss | pass | pass | `port`, `package`, `service`, `mount`, `kernel-param` refused on Windows |
| 1 | appdeploy run and plan | pass | pass | |
| 1 | cancel | pass | pass | |
| 1 | config, each collector | pass | pass | real collectors on Windows: CI job `Real collectors` |
| 1 | update | pass | pass | |
| 2 | bad and replayed jobs run nothing | pass | pass | |
| 3 | timeout and cancel leave nothing | pass | pass | |
| 4 | outside the allowlist runs nothing | pass | pass | |
| 5 | secrets in no log, state or error | pass | pass | checked for the cases the tests make, not proven in general |
| 6 | three hash vectors | pass | pass | |
| 7 | real collectors | pass | pass | apply, keep last good, one failing does not affect the others |
| 8 | bad signature, missing or extra file, old counter | pass | pass | |
| 9 | update, all cases | pass | pass | including rollback and waiting for a job and a config apply |
| 10 | service install, start, stop, uninstall | pass | pass | |
| 11 | DAG, retries, timeouts, outputs | pass | pass | |
| 12 | hostile and unpinned bundles | pass | pass | the internal-symlink test is skipped on Windows |
| 13 | `ssh` with `sudo` become | pass | **not run** | no sshd on the Windows job |
| 13 | `winrm` | **not run** | pass | against the runner itself; not from a Linux agent to Windows |
| 13 | Kubernetes actions and `helm` | pass | **not run** | no cluster on Windows |

## Binary sizes

`CGO_ENABLED=0 go build -trimpath`, Go 1.27.5 (CI uses 1.26 and uploads its own
builds as artifacts), bytes:

| | linux/amd64 | linux/arm64 | windows/amd64 |
|---|---|---|---|
| agent | 111,783,058 | 104,720,873 | 113,133,056 |
| updater | 10,863,838 | 10,105,002 | 11,159,552 |
| jobctl (test tool) | 65,383,653 | 61,721,097 | 66,204,160 |

arm64: CI job `Test (ubuntu-24.04-arm)` runs the whole suite on linux/arm64 (see `progress/W.md` for the result).

## Found and fixed at integration

- **PowerShell jobs stalled for 22 to 32 seconds** (the `TestACheck3Timeout`
  failure). The minimal child environment moved `LOCALAPPDATA` and dropped
  `PSModuleAnalysisCachePath`, so every job rebuilt PowerShell's module cache.
- **The `TestLogs` crash on Windows** ("exception dispatched below goroutine
  stack bottom"). The test made client-go's fake recover a nil pointer fault,
  which on Windows can overflow the goroutine stack (golang/go#81238, open).
  The fault was reproduced on Linux and removed; **the Windows crash itself was
  not reproduced** (4,000 runs on four runners passed before the fix).
- **`jobctl init` in an ordinary Windows folder** wrote an `agent.json` that
  users could read, which the agent refuses. It now restricts its key files.
- **Planning a bundle on a fresh cluster** reported "namespaces not found" for
  every object in a namespace that the bundle creates.
- **A successful `helm` upgrade could be recorded as failed** (a data race in
  `TestHelmInstallUpgradeGetValuesDelete`). Helm 4.3.3's upgrade leaves a
  goroutine that waits for the end of the upgrade or of its context; the action
  cancelled the context on return, and the goroutine could pick that. The
  action no longer cancels a context after helm has returned. Reproduced 3
  times in 12,000 runs under `-race`, none in 12,000 after.

## Not built

Left out by `BUILD.md`: `remote-appdeploy`, notification hooks, agent-side
SOPS/age (`jobctl` decrypts), the `appdeploy` commands `run`, `--set`,
`--set-file` and `--log-file`, enrolment, certificate renewal, key rotation and
key-set records, place-key jobs, network job sources, the config hint channel,
installing collectors, resource limits, and probe.

Also not built:

- `updater recover` is not run at boot. It stops and starts the service, so it
  cannot be an `ExecStartPre` of that service; it needs its own unit (systemd)
  and startup task (Windows). Until then an interrupted update is finished by
  the next `apply` or by hand.
- Warming PowerShell's module cache on a host that has none (`docs/A.md`).
- The design's encrypted job files (decision 76); core and child use pipes.
- A cgroup on Linux: a process that starts its own session escapes the kill.

## Not run or not checked

- Stream W (pull request 362): `run_as` on a domain account, a managed service account, or an
  agent that is not LocalSystem succeeding; SQL Server on arm64 (no image); the three
  collectors on Windows through `agent serve` (only through the sync library's test);
  Windows Server 2016, 2019 and 2022 (CI ran the runner's one version).
- Kerberos for `winrm`; `doas`, `pbrun` and `su` against real hosts.
- `winrm` from a Linux agent to a Windows host; `ssh` from a Windows agent to a
  real sshd.
- Kubernetes and `helm` from a Windows agent.
- `helm` charts from `oci://` or `repo_url` against a real registry or
  repository; OCI bundles against a real registry.
- `-secret` with a successfully decrypted SOPS file (age is tested).
- The access list of `updater.json` on Windows is not checked by the updater.
- arm64 on Windows (no runner).

## Open questions

- **golang/go#81238.** A recovered nil dereference in any dependency of the
  production agent can crash it on Windows, mostly on CPUs with AMX. No Go
  release has the fix. Accept, or pin a patched toolchain?
- Should the agent warm PowerShell's module cache at service start?
- `ssh` `strict_host_key: false` lets a signed workflow skip host key checks.
  `BUILD.md` allows it; should an agent setting be able to forbid it?
