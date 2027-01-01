# Stream C: the appdeploy engine and local actions

## Done

- Bundle sources `inline`, `url`, `git`, `oci`; pins checked before unpacking;
  tar and zip extraction that cannot leave the destination.
- Manifest, parameters (types, defaults, secrets), workflow parsing, DAG with
  layers and cycle detection, parallel jobs under `parallelism`, step retries,
  timeouts, `ignore_errors`, outputs, cancel, deadline.
- Two-pass Jinja2 rendering (gonja) with the filters of `BUILD.md`, alternative
  delimiters, no file access from templates, and a guard that keeps secrets and
  unsafe values out of the workflow text.
- Local actions: `shell`, `http` and `run_sql` (calling stream B), `download`,
  `file`, `git`, `template`, `config-patch`.
- Plan walk (no step runs; `Planner` actions are asked what they would change).
- Tests: unit and fake-action tests in every package, run on Linux (with
  `-race`) and Windows by `.github/workflows/v2-appdeploy.yml`; the example
  bundle in `examples/C/` runs as a test.

## Not done, or not proven

- End-to-end Windows jobs: stream I (jobs cannot run on Windows before stream A).
  See the PR for the list.
- `http` and `run_sql` steps need stream B; until then they fail with "not built".
- `oci` is tested against a local fake registry only.
- `git` over https and `download` against a real server are not tested; the
  tests use a local TLS server and local repositories.
- (fixed) the `appdeploy` row of `TestUnbuiltFails` in `internal/agent` was removed, since the stub it tested is replaced.
- The licence check (`scripts/licenses.sh check`) needs hosts this session could
  not reach; CI runs it. `go mod tidy` is stream I's: `go-digest` and
  `image-spec` are now imported directly and are still marked `// indirect`.
