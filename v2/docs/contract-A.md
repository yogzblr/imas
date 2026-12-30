# Contract notes: stream A

Choices made where `BUILD.md` says nothing. Each is the narrower one.

- **Child environment.** Minimal and fixed, see `A.md`. `agent.ChildEnv` is the
  one place that builds it. A job's `shell` `env` is added to it, and the
  child's environment is never read from the agent's. Windows copies only
  machine-wide variables (`SystemRoot`, `ProgramFiles`, ...) from the agent.
- **Inbox files.** `*.json` is a complete record; others are ignored. The
  record is routed by its unverified `lane` and then verified; a record whose
  signed lane differs is refused.
- **Refused files are deleted.** A record that fails verification, or was
  already taken, is removed from the inbox with a log line and no result.
- **Result lost.** If the result cannot be written, the inbox file stays; the
  `seen` record refuses a second run.
- **Cancel.** The cancel waits (up to 30 s) until the target has ended and its
  directory is gone, then reports `succeeded`. A cancel is refused as not
  running if job id or attempt differ. A cancel has no allowlist entry and takes
  no lock.
- **Agent shutdown** cancels the running job; its result has status `cancelled`
  and the error "agent is stopping".
- **`run_as`** is a user name resolved with the system's account database. A
  user equal to the agent's own account needs no switch. `run_as` never falls
  back to the agent's own rights.
- **Stopping the child** is by closing its stdin (so output so far comes back),
  then a kill of the whole tree after 10 s.
- **Windows `shell`** uses a script epilogue to return the exit code of a
  native command. A native command that failed earlier, followed by a cmdlet
  that succeeded, reports the earlier code.
- **Service name** matches `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`; the executable
  path is absolute.
- **`job_dir`** is created 0711, job directories 0700.
