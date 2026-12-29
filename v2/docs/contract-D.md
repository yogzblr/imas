# Contract notes: stream D

Choices made where `BUILD.md` says nothing, or where it differs. Each is the
narrower one.

## Common

- Errors read `appdeploy: <action>: <host>: <detail>` and are passed through the
  job's masker. A command's stderr is quoted in the error (last 500 bytes,
  masked).
- Output (`steps.<key>`): one host gives that host's stdout; several hosts give
  a JSON object of host to stdout. Each stream is cut at 1 MiB.
- `parallel` (default true) tries every host and reports every failure; with
  `parallel: false` the first failure stops the rest.
- `timeout` is the connect timeout (a Go duration, or seconds). The job and step
  deadlines apply on top and stop everything.
- `Check` rejects unknown fields (nested too) and missing `hosts` or
  command/upload before any step runs. A value that still holds `{{ }}` is not
  judged then; `Run` judges it.
- `upload.src` (ssh and winrm) must lie inside the bundle or the job's work
  directory. A workflow cannot send other files of the agent's host. Links in a
  source tree are refused.

## ssh

- `known_hosts` is relative to the bundle. With `strict_host_key` true (the
  default) and no `known_hosts`, `~/.ssh/known_hosts` is used; if that is missing
  the step fails. `strict_host_key: false` is the one documented opt-out and has
  no other switch. If `known_hosts` holds the host under a key type other than
  the one the server offers first, the connection is retried asking for the known
  types; the key is still verified.
- Keys with a passphrase are not supported (nothing in the contract supplies one).
- `push_key`: `true` installs the public key of `key` into `~/.ssh/authorized_keys`
  (once); a string is the path of another private key whose public half is
  installed. Only the public key is sent.
- `upload.dest`: a file goes to `dest`, or into it when it ends in `/` or is a
  directory; a directory's contents go into `dest`. `mode` is octal; without it
  the source's permission bits are kept.
- `become`: `flags` default to `-n` for sudo and nothing for the others; each
  flag is quoted. `-n` is dropped when a password is given. `su` runs
  `su -l <user> -c <cmd>` with no password (a password for anything but sudo is
  an error). A user name must match `[A-Za-z0-9_.][A-Za-z0-9_.@\-]*`, so it cannot
  be taken for an option.

## winrm

- `auth` defaults to `ntlm`. `protocol` defaults to `https`. `ntlm` over http uses
  the library's NTLM message sealing; `kerberos` over http turns on message
  encryption. `basic` over http is refused.
- `timeout` also sets the WinRM operation timeout.
- Long scripts: BUILD.md says "over 6,000 bytes". The encoded command is about
  2.7 times the script and a WinRM command line may hold 8,191 characters, so the
  step uploads the script when the **encoded command line** passes 6,000
  characters (a script of about 2,200 characters). The file goes to `%TEMP%`
  and is removed on every path.
- `upload.dest` is a Windows path. Chunks (`chunk_kb`, default 8, at most 64)
  travel on stdin, not on the command line. An existing file is replaced.
- Exit codes: PowerShell commands end with a small suffix that returns the exit
  code of the last command (`exit N` of a native command, 1 for a cmdlet error).
  The serialized error stream (CLIXML) is turned back into text.
- `become`: needs a user and a password (the connection's by default). The
  password and the command reach the registering script on stdin; the script
  text holds neither. The run directory is
  `%ProgramData%\imas-appdeploy-<id>`, with inheritance removed and rights for
  the become user, Administrators and SYSTEM only. `task_name` replaces an
  existing task of that name (`-Force`). The wrapper is a `.cmd` file that
  redirects the streams to files, so bytes are not re-encoded. Polling is every
  2 seconds. `timeout` (30 minutes) ends the task and fails the step.

## windows_shell

- `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <script>`;
  the script is a file in the job's work directory (UTF-8 with BOM), removed at
  the end. The cancel kills `powershell.exe`; grandchildren are removed by the
  Job Object that stream A puts around the whole child process.

## Left to stream I (end to end through real jobs)

Windows jobs cannot run until stream A merges. These need a real `agent` and
`jobctl` job on Linux and on Windows:

1. An `appdeploy` job with a `windows_shell` step on Windows: result, exit code,
   output, and `Check` refusing it on Linux before any step runs.
2. An `appdeploy` job with a `winrm` step (including `become` and `upload`)
   against the Windows runner itself, from the Windows agent and from the Linux one.
3. An `appdeploy` job with an `ssh` step (including `become` and `upload`)
   against a real sshd, from the Linux agent and from the Windows agent.
4. Check 3 for these actions: a timeout or a cancel of the job leaves no
   process, no scheduled task, no `imas-appdeploy-*` directory and no
   `ws-*.ps1` file behind.
5. Check 4 and the per-step allowlist: a workflow that uses `ssh`, `winrm` or
   `windows_shell` on an agent that does not allow it runs nothing.
6. Check 5: secrets in `password`, `key` and `become.password` appear in no log,
   result or state file of a real job (the masker is shared by the whole job).
7. Kerberos against a real domain controller; `doas`, `pbrun` and `su` against
   real hosts.
8. Plan mode: these actions do not implement `registry.Planner`, so a plan lists
   them without a diff.
