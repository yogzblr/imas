# Build prompt 09: goss checks on Windows

Already run (pull request 360). Condensed from the original.

```
In v2/, add Windows support to the agent's goss action for five checks:
service, package, port, registry and windows-feature.
Commit as `W: <what>`. Open a draft PR into main. Follow CLAUDE.md.

Scope: v2/internal/actions/gossx/ (new _windows.go files are expected), its tests,
v2/docs/B.md, the goss examples, and the CI workflow that tests gossx. If you need
to change anything else, say why in the PR.

Approach: do not fork goss (v0.4.10). Its public goss.Validate* functions build
their own system.System, so the agent runs the checks itself:
1. Load the gossfile with goss's exported functions, keeping template, vars and
   gossfile: include handling as today.
2. Build system.New("") and replace NewService, NewPackage and NewPort with
   Windows implementations.
3. Call Validate(sys) on each of GossConfig.Resources() and produce the same JSON
   report and summary.
4. registry and windows-feature are not goss types. Take them out of the document
   before goss reads it, evaluate them in the agent, and add their results to the
   same report and summary.
Linux behaviour must not change.

Checks
- service (Service Control Manager): running, enabled (including delayed start).
  runlevels is refused.
- package (Uninstall registry keys, 64-bit and 32-bit views, machine scope):
  installed, versions, matched on DisplayName. Document that per-user installs are
  not listed.
- port (GetExtendedTcpTable, GetExtendedUdpTable): listening, ip, for tcp, tcp6,
  udp, udp6, written as on Linux.
- registry (new): exists and values (type, data), read only, 64-bit view by
  default, view: 32 for the other. Allow HKLM, HKCR, HKU, HKCC. Refuse HKCU.
- windows-feature (new): installed. Get-WindowsFeature names on Server,
  optional-feature names on client editions. Justify the query method in the PR.

Rules
- No CGO. New dependencies only if Apache-2.0, MIT or BSD, and listed in the PR.
- A check that cannot be read (access denied, query failed, unknown name,
  timeout) is a failure with a reason. It never passes, including negative checks.
- Names from the gossfile are never built into a command line or script. If
  PowerShell is used: full path, -NoProfile -NonInteractive, a fixed script, names
  passed as data.
- Read only. Query features once per run and honour the job's deadline.
- Registry data can hold secrets: report only values the gossfile names, masked.
- mount and kernel-param stay refused on Windows; registry and windows-feature are
  refused on Linux. Apply refusals to files pulled in with gossfile: too.
- Matchers on the new types behave as goss matchers do.

Tests on windows-latest: for each type a passing, a failing and an unreadable or
unknown case; for negative assertions prove something present is not reported
absent. Say what was not tested (client editions) in the PR and v2/docs/B.md.
```
