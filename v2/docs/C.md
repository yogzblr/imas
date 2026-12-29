# Stream C: the appdeploy engine and its local actions

Builds step 8a and the plan walk of 8d. `ssh`, `winrm`, `windows_shell` and
`become` are stream D; the Kubernetes actions and `helm`, and their diffs, are
stream E. They register themselves in the same registry and need no change here.

## Run it locally

From `v2/`, in bash. The example writes into a directory you choose:

    go build -o . ./cmd/agent ./cmd/jobctl
    ./jobctl init -dir demo -allow appdeploy,file,template,config-patch,shell
    cp -r examples/C/webapp examples/C/spec-run.yaml examples/C/spec-plan.yaml demo/
    sed -i "s#/tmp/webapp-demo#$PWD/demo/out#" demo/spec-*.yaml
    echo "tok-123456" > demo/token.txt            # a secret; never on the command line
    ./jobctl job -backend demo/backend.json -spec demo/spec-plan.yaml \
        -secret api_token=@demo/token.txt -out demo/job-plan.json
    ./agent run -config demo/agent.json -job demo/job-plan.json -result demo/result-plan.json
    ./jobctl result -backend demo/backend.json -in demo/result-plan.json     # nothing was run
    ./jobctl job -backend demo/backend.json -spec demo/spec-run.yaml \
        -secret api_token=@demo/token.txt -out demo/job-run.json
    ./agent run -config demo/agent.json -job demo/job-run.json -result demo/result-run.json
    ./jobctl result -backend demo/backend.json -in demo/result-run.json
    cat demo/out/app.conf demo/out/settings.yaml

The commands were run on Linux. Jobs do not run on Windows until stream A is
merged (`agent run` has no Windows child yet), so the PowerShell version is
stream I's to write and run. The engine and every local action are tested on
Windows in CI by `.github/workflows/v2-appdeploy.yml`.

Author a bundle with `jobctl inspect <dir>` and `jobctl bundle <dir>`.

## Layout

| Package | What it holds |
|---|---|
| `internal/appdeploy` | job entry (`Run`), bundle fetch (`bundle.go`), manifest and workflow (`manifest.go`), engine (`engine.go`), plan walk (`plan.go`) |
| `internal/appdeploy/tmpl` | the Jinja2 renderer, the filters and the two-pass rules |
| `internal/appdeploy/safearc` | tar.gz, tar.bz2 and zip extraction with every entry kept inside the destination |
| `internal/appdeploy/localact` | `shell`, `http`, `run_sql`, `download`, `file`, `git`, `template`, `config-patch` |

The package is called `localact`, not `local`, because the repository's
`.gitignore` has a `local/` line that would hide a directory of that name.

## Tests

    go test ./internal/appdeploy/...
    CGO_ENABLED=1 go test -race ./internal/appdeploy/...

Check 11 (DAG order and cycles, parallel jobs, retries, step timeout,
`ignore_errors`, outputs, a failed job stops the next layer) is in
`engine_test.go`. Check 12 (wrong SHA-256, unpinned sources, zip-slip, tar-slip,
symlinks) is in `bundle_test.go` and `safearc/safearc_test.go`. The check
numbers are those of `BUILD.md`; stream I runs them as end-to-end jobs.
