# Stream H: host safety and hardening (BUILD-2.md, wave 1)

## Done

- Proxy: `proxy` setting, `internal/proxy`, used by the sync client, the updater
  download and (as the only proxy variables) by job children; credentials from a
  private file, masked in job output. Tested against a local authenticating
  CONNECT proxy for the transport, the sync loop and the job wiring.
- Sync isolation: `configsync.RunWatched`, supervisor with recover, back-off
  and a watchdog on silence; `failed_hash` so a failed set is not retried until
  the hash changes.
- Resource limits: systemd directives chosen by systemd version and cgroup
  layout; tmpfs mount unit for the jobs root; executor cgroup v2 limits
  (verified as root against the kernel) and cgroup v1 limits (file layout only);
  Windows Job Object limits for the service and each executor; what is not in
  force is reported in `agent_stats.limits_not_applied`.
- Soft watchdog on RSS and handles, waiting for the lock, ending with
  `ErrWatchdog` so the service manager restarts the agent.
- Self-report: full `agent_stats`, `restarts` and `last_exit` kept on disk,
  `agent exit-note` for systemd, a note from the updater.
- Job files: table of every file written and who reads it (contract-H.md), `internal/jobcrypt` (per-process key in
  memory), repository chart archive encrypted, Windows ACL on the jobs root,
  sweep cases tested, linked root refused.
- Details and first values: `docs/contract-H.md`.

## Not verified

See the pull request: RHEL 7.9 / cgroup v1 kernels, Windows enforcement (CI
reads limits back, nothing allocates past them), the `limit` exit on Windows,
the proxy with a TLS proxy and CA bundle, NTLM proxies.
