# Contract notes: stream D

Choices made where `BUILD.md` says nothing, or where it differs. Each is the
narrower one.

## No ssh or winrm

The agent has no `ssh` or `winrm` action, even if `allowed_actions` still names
one: such a step is an unknown action, found before the first step runs.

## windows_shell

- `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <script>`;
  the script is a file in the job's work directory (UTF-8 with BOM), removed at
  the end. The cancel kills `powershell.exe`; grandchildren are removed by the
  Job Object that the runtime puts around the whole child process.
- The exit code is that of the last command (`exit N` of a native command, 1 for
  a cmdlet error). A serialized error stream (CLIXML) is turned back into text.
- Errors read `appdeploy: windows_shell: <detail>` and pass through the job's
  masker. Each output stream is cut at 1 MiB.
