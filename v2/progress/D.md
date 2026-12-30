# Stream D: remote appdeploy actions

> **30 December 2026:** `ssh`, `winrm` and their `become` are removed, with
> `.github/workflows/v2-D.yml`. The notes below record the stream as it was.

## Done

- `ssh`: hosts (list or comma string), key (path or PEM in memory) and password
  login, strict host keys by default (`known_hosts`), connect timeout, parallel
  or sequential hosts, SFTP `upload` (file or tree, refuses links and sources
  outside the bundle), `push_key`, cancel closes the connection.
- `become` for `ssh`: sudo, su, doas, pbrun; one quoting function; sudo password
  on stdin only; unknown method is an error, never a run without escalation.
- `winrm`: basic, ntlm, kerberos over `masterzen/winrm`; https by default,
  certificate always verified, `basic` over http refused; `use_cmd`,
  `fail_on_stderr`, `fail_on_ps_errors`; scripts too long for a command line go
  through a temporary `.ps1`; chunked upload (chunks travel on stdin).
- `become` for `winrm`: Scheduled Task, password and command on stdin only, a
  per-run directory limited to the account and Administrators, real exit code
  and both streams read from files, task and directory removed on every path
  including cancel and timeout.
- `windows_shell`: local PowerShell, script in a file in the job directory,
  real exit code, refused on other systems.
- CI: `.github/workflows/v2-D.yml` (real sshd + sudo on Linux; the runner's own
  WinRM and PowerShell on Windows).

## Next

Stream I: see "Left to stream I" in `contract-D.md`.

## Not verified

- Kerberos has no test beyond its argument handling.
- `doas`, `pbrun` and `su` are tested as command lines only.
- WinRM and the Windows parts: written without a Windows machine; the first
  CI run is the first run. See the PR for the result.
