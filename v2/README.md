# v2: single-binary agent

One Go program, `agent`, that takes a signed, sealed job, verifies it, runs it
in a child process and returns a signed, sealed result. It also applies signed
collector configuration fetched over the agent sync API. `updater` replaces the
agent's binary. `jobctl` is the test backend: it makes keys, writes jobs,
configuration sets and updates, and reads results.

- Payload contracts, and where they differ from `BUILD.md`: `CONTRACT.md`,
  `schemas/`.
- What was checked, on which system, and what was not: `REPORT.md`.
- How the parts work: `docs/0.md` (the whole) and `docs/A.md` to `docs/G.md`.

## Run it locally

Needs Go 1.26 or later. Run everything from `v2/`. Every block below is run by
CI (`scripts/readme.py`), in order, in one shell, on Linux (bash) and on Windows
(PowerShell 7, as Administrator).

`jobctl init` writes private test keys into the directory you name. Do not
commit them.

The agent and the updater refuse keys and configuration under a folder that
someone else can write to or owns (`CONTRACT.md`, "Configuration and key
files"). If your checkout is under one, for example a group-writable folder or a
Windows data drive that all users may change, copy `v2/` elsewhere first.

### bash (Linux)

Build and set up:

```bash
CGO_ENABLED=0 go build -o bin/ ./cmd/agent ./cmd/jobctl ./cmd/updater
export PATH="$PWD/bin:$PATH"
rm -rf demo
jobctl init -dir demo -allow shell,http,goss,run_sql,appdeploy,file,template,config-patch
jobctl examples -dir demo/specs

# job <jobctl job flags>: write a job, run it, print the result.
job() {
  jobctl job -backend demo/backend.json -out demo/job.json "$@"
  rm -f demo/result.json
  agent run -config demo/agent.json -job demo/job.json -result demo/result.json
  jobctl result -backend demo/backend.json -in demo/result.json
}
```

`shell`, `http`, `goss`:

```bash
job -command 'uname -a'
job -spec demo/specs/shell.yaml
job -spec examples/I/http.yaml
job -spec examples/I/goss-linux.yaml
```

`run_sql` against PostgreSQL (set `DSN` to yours; `demo/specs` also has specs
for MySQL and SQL Server):

```bash if=IMAS_TEST_POSTGRES_DSN
DSN=$IMAS_TEST_POSTGRES_DSN
sed "s|\"DSN\"|\"$DSN\"|" examples/I/run_sql.yaml > demo/run_sql.yaml
job -spec demo/run_sql.yaml
```

`appdeploy`: look at a bundle, plan it, run it, pass a secret:

```bash
jobctl inspect examples/C/webapp
job -spec examples/C/spec-plan.yaml
job -spec examples/C/spec-run.yaml
printf 's3cret\n' > demo/token
job -spec examples/C/spec-run.yaml -secret api_token=@demo/token
cat /tmp/webapp-demo/app.conf
```

Jobs that must run nothing:

```bash
for fault in tampered expired wrong-agent unknown-key; do
  jobctl job -backend demo/backend.json -command 'echo ran' -fault $fault -out demo/bad.json
  rm -f demo/result.json
  if agent run -config demo/agent.json -job demo/bad.json -result demo/result.json; then
    echo "a $fault job was not refused" >&2; exit 1
  fi
done
```

Cancel, with `agent serve` picking jobs from its inbox (`run`, `serve`: a file
ending in `.json` is taken as complete, so write it elsewhere and move it in):

```bash
agent serve -config demo/agent.json 2> demo/serve.log &
serve=$!
sleep 2
id=$(jobctl job -backend demo/backend.json -command 'sleep 60' -out demo/long.json)
mv demo/long.json demo/state/inbox/long.json
sleep 3
jobctl job -backend demo/backend.json -spec demo/specs/cancel.yaml -target "$id" -out demo/cancel.json
mv demo/cancel.json demo/state/inbox/cancel.json
until [ -f demo/state/outbox/long.json ] && [ -f demo/state/outbox/cancel.json ]; do sleep 1; done
jobctl result -backend demo/backend.json -in demo/state/outbox/long.json
jobctl result -backend demo/backend.json -in demo/state/outbox/cancel.json
kill $serve
```

Collector configuration with real Fluent Bit, Alloy and OpenTelemetry Collector
(Linux; point the variables at your binaries). `examples/I/collectors-demo.sh`
shows the `agent.json` section and runs `jobctl config`, `jobctl serve-sync` and
`agent serve`:

```bash if=IMAS_FLUENTBIT
examples/I/collectors-demo.sh demo/collectors-run
```

`run_as` (the agent must be root, and the user must be able to reach the binary
and the state directory):

```bash
sudo rm -rf /tmp/imas-runas
sudo install -d -m 755 /tmp/imas-runas
sudo cp bin/agent bin/jobctl /tmp/imas-runas/
sudo /tmp/imas-runas/jobctl init -dir /tmp/imas-runas/demo
sudo chmod 755 /tmp/imas-runas/demo
sudo install -d -m 755 /tmp/imas-runas/demo/state
sudo /tmp/imas-runas/jobctl job -backend /tmp/imas-runas/demo/backend.json \
  -spec demo/specs/shell-run-as.yaml -out /tmp/imas-runas/demo/job.json
sudo /tmp/imas-runas/agent run -config /tmp/imas-runas/demo/agent.json \
  -job /tmp/imas-runas/demo/job.json -result /tmp/imas-runas/demo/result.json
sudo /tmp/imas-runas/jobctl result -backend /tmp/imas-runas/demo/backend.json \
  -in /tmp/imas-runas/demo/result.json
sudo rm -rf /tmp/imas-runas
```

Service and update (systemd, root). This installs a service called
`imas-agent`, updates it, and removes it again:

```bash
sudo rm -rf /opt/imas-demo
sudo bin/jobctl init -dir /opt/imas-demo
sudo install -D -m 755 bin/agent /opt/imas-demo/bin/agent
sudo /opt/imas-demo/bin/agent service install -config /opt/imas-demo/agent.json
sudo /opt/imas-demo/bin/agent service start -config /opt/imas-demo/agent.json
sudo /opt/imas-demo/bin/agent service status -config /opt/imas-demo/agent.json

CGO_ENABLED=0 go build -o bin/release/agent \
  -ldflags "-X github.com/yogzblr/imas/v2/internal/version.Version=1.1.0" ./cmd/agent
sudo bin/jobctl update -backend /opt/imas-demo/backend.json -version 1.1.0 \
  -binary bin/release/agent -repo /opt/imas-demo/repo -out /opt/imas-demo/update.json
sudo bin/updater apply -config /opt/imas-demo/updater.json -update /opt/imas-demo/update.json
sudo /opt/imas-demo/bin/agent version

sudo /opt/imas-demo/bin/agent service stop -config /opt/imas-demo/agent.json
sudo /opt/imas-demo/bin/agent service uninstall -config /opt/imas-demo/agent.json
sudo rm -rf /opt/imas-demo
```

After a crash or a reboot in the middle of an update:

```bash manual
sudo bin/updater recover -config /opt/imas-demo/updater.json
```

### PowerShell (Windows, as Administrator)

Build and set up:

```powershell
$env:CGO_ENABLED = '0'
go build -o bin/ ./cmd/agent ./cmd/jobctl ./cmd/updater
$env:Path = "$PWD\bin;$env:Path"
if (Test-Path demo) { Remove-Item -Recurse -Force demo }
jobctl init -dir demo -allow 'shell,http,goss,run_sql,appdeploy,file,template,config-patch'
jobctl examples -dir demo\specs

# Invoke-Job <jobctl job flags>: write a job, run it, print the result.
function Invoke-Job {
  jobctl job -backend demo\backend.json -out demo\job.json @args
  Remove-Item -ErrorAction Ignore demo\result.json
  agent run -config demo\agent.json -job demo\job.json -result demo\result.json
  jobctl result -backend demo\backend.json -in demo\result.json
}
```

`shell`, `http`, `goss`:

```powershell
Invoke-Job -command 'Get-ChildItem C:\Windows\System32\drivers\etc'
Invoke-Job -spec demo\specs\shell.yaml
Invoke-Job -spec examples\I\http.yaml
Invoke-Job -spec examples\B\goss-windows.yaml
```

`run_sql` against PostgreSQL (set `$dsn` to yours):

```powershell if=IMAS_TEST_POSTGRES_DSN
$dsn = $env:IMAS_TEST_POSTGRES_DSN
(Get-Content examples\I\run_sql.yaml -Raw).Replace('"DSN"', "`"$dsn`"") | Set-Content demo\run_sql.yaml
Invoke-Job -spec demo\run_sql.yaml
```

`appdeploy`:

```powershell
jobctl inspect examples\C\webapp
Invoke-Job -spec examples\I\webapp-windows.yaml
Set-Content demo\token 's3cret'
Invoke-Job -spec examples\I\webapp-windows.yaml -secret api_token=@demo\token
Get-Content C:\Windows\Temp\imas-webapp-demo\app.conf
```

Jobs that must run nothing:

```powershell
foreach ($fault in 'tampered', 'expired', 'wrong-agent', 'unknown-key') {
  jobctl job -backend demo\backend.json -command 'echo ran' -fault $fault -out demo\bad.json
  Remove-Item -ErrorAction Ignore demo\result.json
  $refused = $false
  try { agent run -config demo\agent.json -job demo\bad.json -result demo\result.json }
  catch { $refused = $true }
  if (-not $refused) { throw "a $fault job was not refused" }
}
```

Cancel, with `agent serve`:

```powershell
$serve = Start-Process agent -ArgumentList 'serve', '-config', 'demo\agent.json' `
  -RedirectStandardError demo\serve.log -NoNewWindow -PassThru
Start-Sleep 2
$id = jobctl job -backend demo\backend.json -command 'Start-Sleep 60' -out demo\long.json
Move-Item demo\long.json demo\state\inbox\long.json
Start-Sleep 3
jobctl job -backend demo\backend.json -spec demo\specs\cancel.yaml -target $id -out demo\cancel.json
Move-Item demo\cancel.json demo\state\inbox\cancel.json
while (-not ((Test-Path demo\state\outbox\long.json) -and (Test-Path demo\state\outbox\cancel.json))) { Start-Sleep 1 }
jobctl result -backend demo\backend.json -in demo\state\outbox\long.json
jobctl result -backend demo\backend.json -in demo\state\outbox\cancel.json
Stop-Process $serve
```

Collector configuration: sign a set and serve it (the real collectors have not
been run on Windows; `examples\F\collectors.windows.json` is the `agent.json`
section to adapt):

```powershell
jobctl config -backend demo\backend.json -dir examples\F\files -out demo\set.json
```

```powershell manual
jobctl serve-sync -backend demo\backend.json -set demo\set.json
agent serve -config demo\agent.json     # in a second window
```

`run_as` on Windows needs the agent to run as LocalSystem (see `docs/contract-W.md`); otherwise the job fails with `user_switch_failed`.

Service and update. This installs a service called `imas-agent`, updates it,
and removes it again:

```powershell
$root = "$env:ProgramData\imas-demo"
if (Test-Path $root) { Remove-Item -Recurse -Force $root }
jobctl init -dir $root
New-Item -ItemType Directory $root\bin | Out-Null
Copy-Item bin\agent.exe $root\bin\agent.exe
& $root\bin\agent.exe service install -config $root\agent.json
& $root\bin\agent.exe service start -config $root\agent.json
& $root\bin\agent.exe service status -config $root\agent.json

go build -o bin\release\agent.exe `
  -ldflags "-X github.com/yogzblr/imas/v2/internal/version.Version=1.1.0" ./cmd/agent
jobctl update -backend $root\backend.json -version 1.1.0 `
  -binary bin\release\agent.exe -repo $root\repo -out $root\update.json
updater apply -config $root\updater.json -update $root\update.json
& $root\bin\agent.exe version

& $root\bin\agent.exe service stop -config $root\agent.json
& $root\bin\agent.exe service uninstall -config $root\agent.json
Remove-Item -Recurse -Force $root
```

### Kubernetes

`kube-*` and `helm` are `appdeploy` steps and need a cluster to talk to.
`examples/E` (a bundle) shows their use; `-secret` passes the kubeconfig. The
command CI runs against a real cluster is the end-to-end test:

```bash manual
IMAS_TEST_KUBECONFIG=$HOME/.kube/config go test -v -run TestIKube ./e2e
```

`windows_shell` is an `appdeploy` step that runs local PowerShell, on Windows.
The agent has no `ssh` or `winrm` action: to run something on another host,
send that host's agent a job.

## Tests

```bash manual
go test ./...
```

Tests that need a server, a service manager or a collector skip unless their
`IMAS_TEST_*` variable is set; `REPORT.md` lists where CI sets them.
