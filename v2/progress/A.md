# Stream A: runtime

## Done

- Step 2, Windows execution: Job Object with kill-on-close (child assigned
  before it is sent its request); `shell` through `powershell.exe -NoProfile
  -NonInteractive` or `cmd`; `agent.json` access list check (owner,
  Administrators, SYSTEM); `run_as` refused.
- Step 3: partial output on timeout, cancel and shutdown (stdin close, then
  tree kill after 10 s); per-job directory with `TMPDIR`/`TMP`/`TEMP`, removed on
  every end path, swept at start and every 5 minutes without following links.
- Step 4: `run_as` on Linux (user, groups, environment; `invalid_user`,
  `user_switch_failed`).
- Step 9: `agent serve` (inbox, outbox, two lanes, cancel, health, sweep, sync
  loop on its own goroutine, shared lock), `agent service ...`, systemd unit and
  Windows service in `internal/service`.
- Requested in addition: the child and everything a job starts get a minimal
  environment (`agent.ChildEnv`), no longer the agent's.
- Tests: unit (`internal/agent`, `internal/service`), end-to-end
  (`e2e/a_*_test.go`), `.github/workflows/v2-A.yml`.

## Next

- Stream I: run the Windows parts and the service check on the runners; prove
  appdeploy and `http`/`run_sql`/`goss` under the child's minimal environment.

## Not verified

- **Windows has not been run at all**: it is vetted and cross-compiled only. The
  Job Object code, the PowerShell epilogue, the `cmd` command line, the Windows
  service and the `agent.json` access list check are unrun. The ACL check may
  refuse the CI runner's `agent.json` if `jobctl init` creates it with an
  inherited entry for another group; `jobctl` is stream 0's.
- The systemd unit was tested with a fake `systemctl`; the real one needs
  `v2-A.yml` (this container has no systemd).
- `run_as` with a real switch ran here as root with `nobody`; not in CI yet.
- Grandchildren that start their own process group (`setsid`) escape the Linux
  group kill; a cgroup would close that (as in step 1). Killing the group after
  `Wait` could in theory hit a reused group id; the window is small.
- The Windows shell is started and then assigned to its Job Object, so a very
  fast descendant could start before the assignment.
- `v2/README.md` still says "not built yet" for these parts; it is stream I's.
