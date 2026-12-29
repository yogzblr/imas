# Stream D: `ssh`, `winrm`, `become`, `windows_shell`

Code: `internal/appdeploy/remote`. Registered as appdeploy actions `ssh`, `winrm`
and `windows_shell`; an agent allows each by name (`allowed_actions`).

## Run the tests

    go test -race ./internal/appdeploy/remote/        # Linux
    go test ./internal/appdeploy/remote/              # Windows

Without real services, the tests use an in-process SSH server (`fakessh_test.go`,
the same on every platform) and a scripted fake of a Windows host for the
`become` flow. Tests against real services are in `real_test.go`; they skip
unless their variables are set, and fail instead of skipping when
`IMAS_REQUIRE_REAL_SSH=1` or `IMAS_REQUIRE_REAL_WINRM=1` (CI sets them, see `.github/workflows/v2-D.yml`).

| Variable | Meaning |
|---|---|
| `IMAS_TEST_SSH_ADDR`, `_USER`, `_KEY`, `_KNOWN_HOSTS` | a real sshd, key login |
| `IMAS_TEST_SSH_SUDO=1` | the user may `sudo -n` to root |
| `IMAS_TEST_SSH_PWUSER`, `IMAS_TEST_SSH_PWUSER_PASSWORD` | a user whose sudo needs a password |
| `IMAS_TEST_WINRM_HOST`, `_USER`, `_PASSWORD`, `_CA` | a WinRM HTTPS listener (an administrator); `_CA` is a PEM file |

To start a local sshd the way CI does, see the first job of `.github/workflows/v2-D.yml`.

## Use

Examples are in `examples/D/`. A step is `uses: ssh` / `winrm` / `windows_shell`
with the fields of the appendix to `BUILD.md`. What the contract note adds is in
`contract-D.md`.

## Not covered here (stream I proves it)

`docs/contract-D.md` lists the end-to-end checks.
