# Stream D: `windows_shell`

Code: `internal/appdeploy/remote`. Registered as the appdeploy action
`windows_shell`; an agent allows it by name (`allowed_actions`).

The stream also built `ssh` and `winrm` actions, with `become`. They are removed:
an agent runs on every host, so it ships no tool for reaching another one.
`scripts/imports.sh`, run by `v2-agent.yml`, fails if the agent imports an SSH
client, SFTP or WinRM package.

## Run the tests

    go test ./internal/appdeploy/remote/

The tests that run PowerShell skip on other systems; `v2-appdeploy.yml` runs them
on Windows, and `v2-agent.yml` runs a real job with a `windows_shell` step there.

## Use

A step is `uses: windows_shell` with `command`, `dir` and `env`. See
`contract-D.md`.
