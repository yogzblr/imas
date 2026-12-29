# Contract notes: stream 0

Choices made where `BUILD.md` says nothing. Each is the narrower one.

## Allowlist

- `allowed_actions` in `agent.json` is one list. A job of type `action` needs its
  action in it. An `appdeploy` job needs `appdeploy` in it, and **each step's
  `uses` must be in it too**. A workflow therefore cannot use `shell` on an
  agent that does not allow `shell`.
- `cancel` is not subject to the allowlist.

## Payloads

- The schemas in `v2/schemas/` are what the agent enforces, before anything
  runs. Unknown fields, repeated keys, keys differing only in case and trailing
  data are refused. Errors name fields and rules, never values.
- `shell`: `command`, `dir`, `env`, and `shell` (`powershell` or `cmd`, Windows
  only). Stream A implements `shell`; until then a job that sets it fails.
- `http`: `method`, `url`, `headers`, `body`, `timeout_seconds`, `ca_pem`
  (replaces the system roots), `expect_status`, `body_contains`, `extract`
  (name to gjson path).
- `run_sql`: `driver`, `dsn`, `query`, `params` (scalars only), `max_rows` (at
  most 100000), `max_bytes` (at most 1 MiB).
- `goss`: `gossfile` (YAML text), `vars` (object).
- `appdeploy`: `mode` is required. `sha256` is required for `inline` and `url`
  and refused for `git` and `oci`. `url` and `git` must be `https://`.
- Structured results of `http`, `run_sql` and `goss` are in the sealed body's
  `output` field. If the body is too large, stdout and stderr are cut first and
  `output` is then dropped whole, with `truncated` set.

## Lanes

A target is required for `cancel` and refused on executor jobs. A job that breaks
a lane rule is refused: no result is written.

## Configuration

- `agent.json` refuses unknown fields. Relative paths are resolved against its
  directory.
- `group` is a field of `agent.json`: the sync signatures cover the agent's own
  group.
- Collector commands are argument lists, never shell strings. `{dir}` is the
  directory of the set being checked; an argument containing `{file}` is
  repeated per file.

## jobctl

- A spec is YAML: `type`, `timeout_seconds`, `run_as`, `target`, `payload`,
  `bundle_dir`. Unknown fields are refused.
- `-secret` takes only `name=@file`. One trailing newline is removed. age files
  need `-identity`; SOPS files use SOPS's own key settings. A file that looks
  encrypted and cannot be decrypted is an error.
