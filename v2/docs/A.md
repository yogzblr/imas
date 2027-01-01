# Stream A: runtime

How the agent runs a job, and how to run and install it. The seams are in
`0.md`; wire choices are in `contract-A.md`.

## Run one job from a file

    ./agent run -config agent.json -job job.json -result result.json

## Run as a daemon: `agent serve`

    ./agent serve -config agent.json

- **Inbox and outbox** (`inbox`, `outbox` in `agent.json`; default
  `<state_dir>/inbox` and `outbox`). A writer creates the record under a name
  that does not end in `.json`, then renames it: a `*.json` file is taken as
  complete. The result has the same name in the outbox and is written
  atomically. The inbox file is removed once the result is written, or when the
  job was refused (a refused job produces no result and the log says why).
- **Two lanes.** One executor job and one control job run at a time, each on its
  own goroutine, so a `cancel` is handled while a job runs. The lane is the
  record's signed `lane`; a record is refused if it was routed to a lane it is
  not signed for.
- **Sync loop.** Runs on its own goroutine when `agent.json` has `sync`. If it
  returns an error (it does until stream F merges) the error is logged and jobs
  carry on.
- **Health.** `health_file` is written at start and every 10 s.
- **Sweep.** Leftover job directories are removed at start and every 5 minutes.
- Executor jobs hold `lock_file` shared while they run, so the updater, which
  takes it exclusively, waits for them. A cancel does not take the lock: it
  would otherwise queue behind an updater that is itself waiting for the job it
  should stop.

## The child process and its environment

Each action runs in a copy of the binary (`agent __exec`), started per job.

- **Environment.** The child gets only: `PATH` (system directories),
  `LANG=C.UTF-8`, `HOME`, and `TMPDIR`, `TMP`, `TEMP` pointing at the job
  directory (Linux). On Windows: `SystemRoot`, `windir`, `PATH`, `ComSpec`,
  `PATHEXT`, a few machine-wide variables (`ProgramFiles`, `ProgramData`, ...)
  and the temporary variables. Nothing of the agent's own environment passes
  through: tokens, proxy settings, the service manager's variables. With
  `run_as`, `HOME`, `USER` and `LOGNAME` are the target user's. A job's own
  `env` is added on top by `shell`. See `agent.ChildEnv`.
- **PowerShell module cache** (Windows). `PSModuleAnalysisCachePath` is the
  host's own value, or else the cache under the agent account's
  `LOCALAPPDATA`. The child's `LOCALAPPDATA` is the job directory, so without
  this every job rebuilt the cache: 22 to 32 s on a GitHub runner, against
  0.4 s with it. On a host where the cache was never built, jobs stay slow
  until one PowerShell process of that account lives about 10 s after its
  first command, which is when PowerShell saves it. The agent does not warm
  it.
- **Working directory** is the job's directory unless the job names `dir`.
- **Job directory.** `<job_dir>/<job_id>-<attempt>` (default
  `<state_dir>/jobs`), mode 0700, removed on every end path, including timeout,
  cancel and error, before a cancel is answered. `job_dir` itself is 0711 so a
  `run_as` user can reach its own directory; the state directory above it must
  also be traversable by that user.
- **Stopping.** The core keeps the child's stdin open. At timeout, cancel or
  agent shutdown it closes stdin; the child stops what it started and answers
  with the output so far. If it has not answered in 10 s, its whole process
  tree is killed. Linux: the child leads a process group and `shell` puts its
  command in another; both are killed. Windows: the child is assigned to a Job
  Object with kill-on-close before it is sent its request, and `shell` uses a
  second one.

## `run_as` (Linux)

`run_as` is a user name. The child starts as that user with its group and
supplementary groups. The agent itself keeps its rights. Result reasons:

| reason | when |
|---|---|
| `invalid_user` | no such user |
| `user_switch_failed` | the agent is not root and the user is another one; the account's groups cannot be read; the child cannot start as the user (for example it cannot execute the agent binary) |

On Windows `run_as` is done by the LocalSystem agent with a password-less logon
of the account (S4U); see `contract-W.md`.

## `shell`

Linux: `/bin/sh -c`. Windows: `powershell.exe -NoProfile -NonInteractive
-Command` (default) or `cmd.exe /d /s /c` (`"shell": "cmd"`), exit code of the
last native command. Output is cut at 1 MiB per job and `truncated` is set.

## Windows `agent.json`

`agent.json` is refused unless only its owner, Administrators and SYSTEM have
any read or write right on it.

## Service

    ./agent service install -config agent.json   # systemd unit / Windows service
    ./agent service start|stop|status|uninstall -config agent.json

`internal/service.Controller` is the same thing as a library, for the updater.
The unit is written to `/etc/systemd/system/<service_name>.service` with
`Restart=on-failure` and `KillMode=control-group`. `Stop` returns once the unit
has stopped. The Windows service restarts after a failure. Both need root or
an Administrator.

## Tests

    go test ./...                      # unit and end-to-end, both platforms
    sudo env "PATH=$PATH" IMAS_TEST_SERVICE=1 go test -run 'TestACheck10Service|TestARunAsLinux' ./e2e

`TestACheck10Service` installs a real service and runs only where
`IMAS_TEST_SERVICE` is set; `.github/workflows/v2-A.yml` sets it.
