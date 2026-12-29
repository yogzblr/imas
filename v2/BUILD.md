# Build prompt 06: the v2 single agent, its updater and a local payload generator

Version 4.0 (29 December 2026). Replaces 3.0: the build is split into parallel sessions, and step 1 of the agent is now on `main` (pull request 339 merged). appdeploy is written from scratch inside the agent (decision 162) and specified in the appendix, consolidated from the appdeploy reference guide and the three build prompts (v2, v3, v4). Covers FR-71 to FR-73, the collector configuration requirements (FR-17, FR-19, FR-54) over the agent sync API, and decisions 156 to 162. Starts from `main` of https://github.com/yogzblr/imas. Nothing below step 1 has been built; every pass criterion is a target.

**How to use**

The sessions cannot see this Project, so put this file in the repository first:

```bash
git fetch origin && git switch -c v2-agent origin/main
cp <path to this file> v2/BUILD.md
git add v2/BUILD.md && git commit -m "v2: build prompt" && git push -u origin v2-agent
```

| Phase | Sessions | What to type in Claude Code |
|---|---|---|
| 1 | One: foundation | `Read v2/BUILD.md and run stream 0.` Then review and merge its pull request into `v2-agent`. |
| 2 | Seven at once: A to G | `Read v2/BUILD.md and run stream A.` (and so on to G) |
| 3 | One: integration, after A to G are merged | `Read v2/BUILD.md and run stream I.` |

Give each session its own clone, cloud session or worktree (`git worktree add ../imas-A origin/v2-agent`). Sessions never share a working directory. Go 1.26 or later. If a session stops, start it again with the same line and add "continue".

---

FLAG FOR SECURITY REVIEW

You are building one agent in `v2/`, as one of several sessions. Your stream is named in the instruction that sent you here; if none is named, stop and ask. Read `CLAUDE.md`, `v2/CLAUDE.md`, `v2/README.md`, this whole file and all code in `v2/` first.

**Streams.** Branch `v2/<stream>` from the integration branch `v2-agent` (stream I works on `v2-agent` itself). Commit as `v2-<stream>: <what>`. Open a draft pull request **into `v2-agent`** with FLAG FOR SECURITY REVIEW at the top; only stream I opens one into `main`. Never merge. Keep `v2/progress/<stream>.md` (done, next, not verified), read it first and update it with every commit.

**File scope:** the paths your stream owns (below), `v2/progress/`, `v2/docs/`, `v2/examples/<stream>/`, `v2/e2e/<stream>_*_test.go`, `.github/workflows/v2-<stream>.yml` and `docs/status/days/`. Streams 0 and I also own `.github/workflows/v2-agent.yml`. Change nothing else. If you need a change in a file you do not own, stop and say what and why.

The design documents for the wire formats are not in this repository. This prompt states what you need. Where it says nothing, make the narrowest choice, record it in `v2/docs/contract-<stream>.md` and say so in the pull request. Do not guess silently.

## What the agent must do

1. Run an app deploy workflow. The engine (appdeploy) is written here from scratch; see the appendix.
2. Run a one-time shell command, SQL statement or HTTP call.
3. Configure Fluent Bit, Grafana Alloy and the OpenTelemetry Collector from the agent sync API. **No OpAMP and no Alloy `remotecfg`.**
4. Run a goss YAML file to validate the host.

One binary `agent` that starts itself for each job. `updater` is a separate binary. `jobctl` is a test tool that plays the backend. Linux and Windows.

## Rules that hold throughout

- Every job, configuration set and update passes its signature, identity, validity and allowlist checks, whatever its source. No flag or environment variable skips one. No test key is compiled in.
- Fail closed: an unmet requirement fails the job and nothing runs.
- Payload clear text, DSNs, headers, bodies and parameters marked secret are never logged or written to disk (except as a tool that the job runs needs, inside the job directory), and errors must not echo them.
- No CGO. Do not import the old `internal/` packages; copy and trim if useful.
- Licences: Apache-2.0, MIT, BSD (2 and 3 clause), ISC and MPL-2.0 (unmodified, or changes shared). Scan the whole graph for `GOOS=linux` and `GOOS=windows`, write `v2/LICENSES.md` from the scan, and make CI fail on any other licence. Stop and ask before adding one. Known from a scan on 28 December 2026: `go-sql-driver/mysql` is MPL-2.0; goss v0.4.10 pulls `hashicorp/logutils` (MPL-2.0); pgx v5 and `go-mssqldb` need only MIT and BSD.

## Contracts

### Jobs and results (keep what step 1 implements)

`job.v1`: Ed25519 signature over the canonical JSON (RFC 8785) of every field except `signature`; payload sealed with HPKE (X25519, HKDF-SHA256, AES-128-GCM) to the agent's encryption key; `job-result.v1` sealed to `result_key` and signed by the agent. Records are at most 5,000,000 bytes. Result status is `started`, `succeeded`, `failed`, `timed_out` or `cancelled`; `reason` is null, `not_running`, `invalid_user` or `user_switch_failed`.

`type` (step 1 sends everything as `appdeploy`; change that):

| lane | type | payload |
|---|---|---|
| executor | `action` | `{"action":"shell"\|"run_sql"\|"http"\|"goss","with":{...}}` |
| executor | `appdeploy` | `{"workflow":"...","bundle":{"inline":"<base64 tar.gz>"} or {"url":"https://..."},"sha256":"<hex of the bundle>","params":{},"secrets":{}}` |
| control | `cancel` | empty object; the envelope's `target` is `{"job_id","attempt"}` |

`type` `action` is a draft that is not in the design contract yet. The control lane accepts only `cancel`; an executor type there, or `cancel` on the executor lane, is refused. A cancel stops the running executor job only if the target matches; the stopped job reports `cancelled` and the cancel reports `succeeded`, otherwise `failed` with `not_running`.

Write one JSON Schema per payload in `v2/schemas/`. The agent rejects unknown fields in a payload.

### Agent sync API (collector configuration)

`POST /v1/agent/sync`, JSON, over mTLS. The server takes identity from the client certificate URI SAN `spiffe://<trust-domain>/t/<tenant>/g/<group>/e/<agent_id>`.

Request: `agent_id`, `agent_version`, `os`, `clock`, `agent_stats` (optional: `uptime_s`, `restarts`, `last_exit`, `rss_bytes`, `handles`), `collectors` (subset of `fluent-bit`, `otel-collector`, `alloy`), `hash` (of the last set received and tried, or `""`), `state` (`applied`, `applying`, `failed`, `stale`), `collector_status` (per collector: `state`, `health` of `healthy`/`unhealthy`/`stopped`, `last_good_hash`, `reason`).

Response: `204` when `hash` is current. Otherwise `200` with `hash`, `server_time`, `manifests` and `files`. Any other status means back off.

- File: `tenant` (own or `*` for shared), `collector`, `name` (`^[0-9]{3}-[A-Za-z0-9._-]{1,100}$`), `encoding` (`utf-8` or `base64`), `content`, `sha256` (of the decoded content), `version`, `key_id`, `signature`. The signature is Ed25519 over canonical JSON of `tenant`, `group`, `collector`, `name`, `status`, `sha256`, `version`, `key_id` (group is the agent's own, status is `active`).
- Manifest: `tenant`, `group`, `counter`, `files` (`collector`, `name`, `version`, `sha256`), `not_after`, `key_id`, `signature` over canonical JSON of the other fields.
- A tenant file replaces a shared file with the same collector and name. Apply a set only when the files received are exactly the merged manifest list at the listed versions and hashes. Refuse a bad signature, an unknown key, a wrong tenant or group, and a file version or manifest counter lower than the highest seen (keep these on disk). An expired manifest keeps the last good set and reports `stale`.
- Set hash: one line `<collector>/<name> <sha256>\n` per active file, sorted byte-wise by `<collector>/<name>`, SHA-256 of the whole text. Recompute it and compare with the response. Test vectors: a file `020-linux-os-cpu.conf` with content `"[INPUT]\n    Name  cpu\n    Tag   linux-os.cpu\n    Interval_Sec  30\n\n[FILTER]\n    Name   modify\n    Match  linux-os.*\n    Add    category linux-os\n"` has content sha256 `657690d644762a19ffc748498784870772db6f0848e846d31ac77e23da9e3933`; the set hash is `cb82eada1832da7ac0227a15e74992b0e7b531fe001c6e32263563e0ca3eb74c` under `fluent-bit` and `14998013fca1487368da5c6b628d5233b8455e35b736364f939a9cda67f115f7` under `alloy`. An empty set hashes the empty text.
- Poll every 60 s with up to 10% jitter, random first delay, exponential back-off to 15 minutes, and once right after applying a set.
- Apply each collector independently, files in name order. Write to a new directory, validate, switch, reload or restart, check health. On failure return to the last good set, leave the other collectors alone and report `failed` with a reason. Reload a collector only when its files changed. Check each collector's real commands against its current documentation and binary: Fluent Bit dry run; `alloy validate` and `POST /-/reload` (Alloy can apply a set partly, so test that case); the Collector's `validate` with repeated `--config`.
- The sync loop runs outside the job lanes: a job or its failure never stops it. It holds the shared lock that the updater takes exclusively.
- `agent.json` sets, per installed collector, its config directory and how to validate, reload and check health. Installing the collectors is not the agent's job.

Configuration files are signed, not encrypted, and carry no secrets. Do not add encryption to them.

## Streams

Stream 0 runs alone. A to G run at the same time and must not depend on each other's unmerged code. Step numbers refer to "Build steps"; check numbers to "Tests".

| Stream | Builds | Steps | Owns (under `v2/`) | Checks |
|---|---|---|---|---|
| 0 | Foundation | 1 and the seams below | everything | 2, 4 |
| A | Runtime: Windows, job directory, `run_as`, service mode, cancel | 2, 3, 4, 9 | `internal/agent`, `internal/service`, `internal/actions/shell*`, `cmd/agent` | 3, 10 |
| B | `http`, `run_sql`, `goss` actions | 5, 6, 7 | `internal/actions/{httpx,sqlx,gossx}` | its part of 1, 5 |
| C | appdeploy engine and local actions | 8a, and the plan walk of 8d | `internal/appdeploy/` except `remote`, `kube` | 11, 12 |
| D | appdeploy `ssh`, `winrm`, `become`, `windows_shell` | 8b | `internal/appdeploy/remote` | 13 (ssh, winrm) |
| E | appdeploy Kubernetes, `helm`, plan diffs | 8c, the diffs of 8d | `internal/appdeploy/kube` | 13 (kind) |
| F | Collector configuration | 10 | `internal/configsync`, `cmd/jobctl/config*.go` | 6, 7, 8 |
| G | Updater | 11 | `internal/updater`, `cmd/updater`, `cmd/jobctl/update*.go` | 9 except the waiting |
| I | Integration | none new | everything | all of 1 to 13 |

### Stream 0: the seams

Everything that two streams would otherwise both edit is written here, once. Stubs fail closed with "not built"; no stub reports success.

- The job types and lane rules of Contracts, and every `agent.json` field that any stream needs, including collectors, sync API, updater and allowlist settings.
- Interfaces with stubs: the actions (`httpx`, `sqlx`, `gossx`), the appdeploy action registry and the planner that C calls and D and E implement (each action registers from its own package), `configsync.Run(ctx, config)` that `agent serve` calls, and `service.Controller` (install, start, stop, status) that A implements and G calls.
- Written in full: the shared and exclusive file lock (`internal/lock`), secret masking and the job log.
- One JSON Schema per payload, and the end-to-end test helpers in `v2/e2e/`.
- `jobctl` with one file per command and self-registration, so F and G only add files. `jobctl inspect` and `jobctl bundle`.
- All third-party dependencies this file names, pinned in `go.mod`, held by `v2/internal/deps/deps.go` with build tag `deps` until real imports exist. Scan their licences now and write `v2/LICENSES.md`.
- `.github/workflows/v2-agent.yml`, running on pushes and pull requests that touch `v2/`, for both `main` and `v2-agent`.

### Rules for streams A to G

- Do not edit `go.mod`, `go.sum`, `internal/envelope`, `internal/canon`, `internal/agent/config.go` (except stream A) or the interfaces from stream 0. A missing dependency: stop and ask. A wrong interface: change nothing, say what you need, and finish what you can behind it.
- Write tests against fakes for other streams' parts and list what stream I has to prove for real.
- Put your run instructions in `v2/docs/<stream>.md`, contract notes in `v2/docs/contract-<stream>.md`, and examples in `v2/examples/<stream>/`.
- Real services your checks need (sshd, databases, collectors, `kind`) go in your own workflow file.

### Stream I: integration

After A to G are merged: remove `internal/deps`, run `go mod tidy`, prove everything the streams listed as faked, run all checks on Linux and Windows (including an update that waits for a running job and a configuration apply, and appdeploy using the real `http` and `run_sql`), and write the deliverables. Open the draft pull request from `v2-agent` into `main`.

## Build steps

1. **Payload generator** (so every later step is tested through it). `jobctl init` writes agent and backend keys and a test CA. `jobctl examples -dir <d>` writes one editable spec file per use case. `jobctl job -spec <file> -out job.json` validates the spec against its schema, seals and signs. `jobctl result` verifies and decrypts. `jobctl job -fault tampered|expired|wrong-agent|unknown-key` writes bad jobs for tests. Secrets may come from `-secret name=@file`, never required on the command line.
2. **Windows execution.** Job Object with kill-on-close; assign the child first, then send it the request on stdin. `shell` uses `powershell.exe -NoProfile -NonInteractive` (`cmd` selectable) with the real exit code. Refuse an `agent.json` readable by others than the owner, Administrators and SYSTEM. `run_as` on Windows stays refused.
3. **Timeouts, output, job directory.** A timed-out or cancelled job returns the output so far. Each job has its own directory, with `TMPDIR`, `TMP` and `TEMP` pointing into it, removed on every end path; sweep leftovers at start and every 5 minutes without following links.
4. **`run_as` on Linux.** User, groups and environment switched for the child only; `invalid_user` or `user_switch_failed` otherwise.
5. **`http`.** Standard library. Method, URL, headers, body, timeout, custom CA, expected status, body contains, value extraction (`tidwall/gjson`). Response capped at 1 MB. No option to skip TLS verification. No credentials forwarded to another host on redirect.
6. **`run_sql`.** PostgreSQL (pgx), SQL Server (go-mssqldb), MySQL (go-sql-driver/mysql). Parameterised queries, row and size caps, the job deadline applies.
7. **`goss`.** goss linked as a library; the YAML and its variables travel in the payload; the result is goss's pass and fail report, and a failed validation is a `failed` job. A goss file can run commands, so `goss` is allowed by name. Check the current API in the goss source. goss treats Windows as alpha: report which resource types you tested there.
8. **App deploy**, to the appendix, in four parts: (8a) manifest, template, DAG and step engine with `shell`, `file`, `download`, `template`, `config-patch`, `git`, `run_sql`, `http`; (8b) `ssh` and `winrm` with `become`, and `windows_shell`; (8c) the Kubernetes actions and `helm`; (8d) plan mode with diffs.
9. **Service mode and cancel.** `agent serve` picks up job files from an inbox and writes results atomically to an outbox, one executor job and one control job at a time, and runs the sync loop. Install as a systemd unit and a Windows service.
10. **Collector configuration.** The sync client and apply logic above. `jobctl config -dir <files>` signs a set and its manifest; `jobctl serve-sync` is a local mTLS server for `/v1/agent/sync` that serves it. `-fault` options serve a bad signature, a missing file, an extra file and an old counter.
11. **Updater.** `jobctl update` writes a manifest (`tenant`, `group`, `ring`, `components` of `component`, `version`, `min_version`, `os`, `arch`, `sha256`; `key_id`; `signature`; `version`), signed with a release key separate from the job key, then HPKE sealed to the updater's key. No URL: the updater reads the binary from a repository (folder or HTTPS base URL) in its own config. Verify signature, SHA-256, OS, arch, ring and `min_version`; refuse an older version. Run the staged binary's `selftest`, take the exclusive lock, stop, swap, start, and roll back if the new agent is not healthy in 60 s. Survive being killed between any of these.

Out of scope: `remote-appdeploy`, notification hooks, enrolment, certificate renewal, key rotation and key-set records, `place-key` jobs, network job sources, the config hint channel, installing collectors, resource limits, `probe`.

## Tests

Unit tests with each step. End-to-end tests build the real binaries, create every payload with `jobctl`, and run on Linux and Windows (platform helpers, not skipped Windows tests).

| # | Check |
|---|---|
| 1 | Each use case succeeds and fails correctly: shell, run_as, http, run_sql on each database, goss, appdeploy (run and plan), cancel, config for each collector, update |
| 2 | Tampered, expired, wrong-agent, unknown-key and replayed jobs run nothing |
| 3 | Timeout and cancel leave no process behind, including grandchildren, and no job directory |
| 4 | An action outside the allowlist runs nothing |
| 5 | Secrets put in a payload appear in no log, state file or error |
| 6 | The three hash vectors (two above and the empty set) match |
| 7 | With real Fluent Bit, Alloy and OpenTelemetry Collector (pinned versions, SHA-256 checked): a set applies and the collector runs it; an invalid set keeps the last good one; a failing collector does not affect the others |
| 8 | A bad signature, missing or extra file, or older counter applies nothing |
| 9 | Update succeeds; bad signature, bad hash, downgrade and failing self-test change nothing; an agent that does not come up is rolled back; an update waits for a running job and a configuration apply |
| 10 | Service install, start, stop and uninstall |
| 11 | App deploy: DAG order and cycles, parallel jobs, retries, step timeout, `ignore_errors`, step outputs, a failed job stops the next layer |
| 12 | App deploy bundles: wrong SHA-256, unpinned source, zip-slip, tar-slip and symlink entries are refused |
| 13 | `ssh` against a real sshd (with `sudo` become) and `winrm` against the Windows runner itself; Kubernetes actions and `helm` against a `kind` cluster on the Linux runner |

CI runs `ubuntu-latest` and `windows-latest`: vet, tests (`-race` on Linux), `gofmt` check, licence check, and `CGO_ENABLED=0` builds for linux/amd64, linux/arm64 and windows/amd64 uploaded as artifacts. Real PostgreSQL on both runners; SQL Server and MySQL when a DSN is set. Push and watch with `gh` until your workflows pass. Never make a test pass by weakening or skipping it.

## Deliverables

Every stream: code and tests, `v2/progress/<stream>.md`, a status fragment `docs/status/days/YYYY-MM-DD/v2-<stream>.md`, and a draft pull request that states what was built, what was left out or faked, and open questions. Say "ready for review", never "done".

Stream I also:

- `v2/README.md`: a "run it locally" section with the exact commands for every use case, for bash and PowerShell, each of which you have run.
- `v2/examples/`: spec files, a sample goss file, app deploy bundle and collector configs that all work. No keys or generated payloads committed.
- `v2/CONTRACT.md` and `v2/schemas/`: the payload contracts, merged from the stream notes, with every place they differ from or extend this file.
- `v2/REPORT.md`: the check table with Linux and Windows results and the CI run link, binary sizes, and what was not built or not run, by name.

---

## Appendix: appdeploy specification

Write it as packages under `v2/internal/appdeploy/`, run by the agent's child process for an `appdeploy` job. It is not a separate binary and has no `run` command: a workflow runs only from a verified job. `jobctl inspect <dir>` (name, parameters, workflows) and `jobctl bundle <dir>` (tar.gz and SHA-256) help authoring.

### Payload (replaces the `appdeploy` row in Contracts)

```json
{"mode":"run"|"plan","workflow":"install","parallelism":0,
 "bundle":{"inline":"<base64 tar.gz>"} | {"url":"https://..."} |
          {"git":"https://...","commit":"<full SHA>"} | {"oci":"registry/name@sha256:..."},
 "sha256":"<hex, for inline and url>","params":{},"secrets":{}}
```

`workflow` defaults to the manifest's `default_workflow`. No source without a pin: no branch or tag names, no OCI tags. Secrets are parameters that are masked everywhere. `jobctl job -secret name=@file` decrypts an age or SOPS file before sealing, so the agent needs no SOPS or age code and holds no such keys.

### Bundle and manifest

`manifest.yaml` at the root (accept one wrapper directory): `name`, `version` (required), `description`, `default_workflow`, `template_delimiters` (`default`, or `alternative` = `{< >}`, `{<% %>}`, `{<# #>}`), `params` (name to `type` `string`/`int`/`bool`/`list`, `required`, `default`, `description`), `workflows` (name to file). At least one workflow, every file present, every required parameter given, values checked against their type. A `list` given as a string is split on commas.

### Workflow

```yaml
name: Install
jobs:
  - name: A            # unique
    needs: [B]         # optional
    steps:
      - name: s1       # unique in the job
        uses: shell
        with: {...}
        output: key    # optional, unique in the workflow
        ignore_errors: false
        retries: 0
        retry_delay: "5s"
        timeout: ""    # optional, per attempt
```

- Jobs form a DAG; reject cycles and unknown `needs`. Jobs of one layer run in parallel (`errgroup`), capped by `parallelism` (0 = no cap). Steps run in order. A failed job cancels its layer, waits for it, and no later layer starts.
- Templates are Jinja2 (`nikolalohinski/gonja/v2`). The workflow file is rendered before parsing, and each step's `with` again just before it runs, with the latest outputs. `steps.*` references must survive the first rendering. A step output is data and is never rendered as a template itself. gonja fails on some nested conditional expressions: add a test and document what is not supported.
- Context: `params`, `steps.<key>` (stdout; parsed when it is JSON, so `steps.<key>.<field>` works), `manifest_dir`, `env` (only the child's minimal environment).
- Filters: `b64encode`, `b64decode`, `to_yaml`, `from_yaml`, `to_json`, `to_json_pretty`, `from_json`, `to_toml`, `from_toml`, `sha256`, `sha512`, `quote`, `squote`, `indent(n)`, `nindent(n)`, `regex_replace`, `regex_match`, `file_content`, `split`, `trim`.
- The job deadline and cancel stop every action and retry wait. No process stays behind.

### Actions

Unknown actions and unknown `with` fields are errors, found before the first step runs.

| Action | `with` |
|---|---|
| `shell` | `command`, `dir` (default `manifest_dir`), `env`. `sh -c` on Linux, PowerShell on Windows |
| `windows_shell` | `command`, `dir`, `env`. Local PowerShell; an error on other systems |
| `http` | as the agent's `http` action (same code) |
| `run_sql` | `dsn`, `query`, `driver` (`mysql`, `postgres`, `sqlserver`; inferred if absent). Same code as the agent's `run_sql`. Output `{"rows":[],"row_count":n,"duration_ms":n}` or `{"rows_affected":n,"duration_ms":n}` |
| `download` | `url`, `dest`, `checksum` (`sha256:` or `sha512:`), `executable`, `headers` |
| `file` | `action`: `mkdir` (`path`, `mode`), `unarchive` (`src`, `dest`, `format` zip/tar.gz/tar.bz2), `archive` (`src`, `dest`, `format` zip/tar.gz), `copy` (`src`, `dest`), `remove` (`path` or `paths`), `chmod` (`path`, `mode`; an error on Windows). Block path traversal and symlink escape on extraction |
| `git` | `repo`, `dest`, `ref`, `depth` (1), `auth` (`username`, `password`). `go-git`, no git binary |
| `template` | `src`, `dest`, or `templates: [{src,dest}]`; `vars` |
| `config-patch` | `file`, `format`, `operations: [{path, value, delete}]`; YAML keeps comments and order (`yaml.Node`), JSON keeps formatting (`sjson`), TOML (`go-toml/v2`, comments are lost). Paths like `a.b[0].c`, `\.` for a literal dot |
| `ssh` | below |
| `winrm` | below |
| `kube-apply` | `kubeconfig`, `manifests` (files or HTTPS URLs, multi-document), `namespace`, `server_side` (true), `field_manager` (`appdeploy`) |
| `kube-exec` | `kubeconfig`, `pod` or `label_selector`, `namespace`, `container`, `command`, `stdin` |
| `kube-logs` | `kubeconfig`, `pod` or `label_selector`, `namespace`, `container`, `tail_lines`, `since_seconds`, `previous`, `timestamps`, `fail_on_patterns` |
| `kube-scale` | `kubeconfig`, `name`, `replicas`, `namespace`, `kind` (`deployment`, `statefulset`) |
| `kube-rollout` | `kubeconfig`, `name`, `namespace`, `action` (`status`, `restart` default, `pause`, `resume`, `undo`), `timeout` (300 s) |
| `kube-namespace` | `kubeconfig`, `name`, `action` (`create`, `delete`), `labels`, `annotations`. Never delete `default` or `kube-*` |
| `kube-resource` | `kubeconfig`, `kind` (pods, configmaps, secrets, deployments, daemonsets, statefulsets, services), `action` (`list`, `get`, `create`, `delete`, `patch`), `namespace`, `name`, `spec` or `spec_file`, `patch` |
| `kube-node` | `kubeconfig`, `action` (`list`, `cordon`, `uncordon`, `drain`, `patch`), `name`, `patch`, `force`, `ignore_daemonsets` (true), `delete_emptydir_data`, `grace_period` (30) |
| `kube-port-forward` | `kubeconfig`, `pod` or `label_selector`, `namespace`, `ports` or `local_port`+`remote_port`, `duration` (60 s), `http_check`, `http_check_expected` (`200,302`) |
| `kube-pod-restart` | `kubeconfig`, `pod`, `namespace` |
| `helm` | `action` (`install` default, `upgrade`, `delete`, `get-values`), `kubeconfig`, `release`, `chart` (OCI, repo/name or path), `version`, `namespace`, `create_namespace`, `wait`, `timeout` (5m), `values`, `values_files`, `set`. Install and upgrade are upgrade-or-install. Merge order: `values_files`, `values`, `set` |

`kubeconfig` is a path or inline YAML.

**`ssh`:** `hosts` (list or comma string), `command`, `user` (root), `key` (a path, or PEM content detected by `-----BEGIN` and kept in memory), `password`, `push_key` (true, or a key path), `parallel` (true), `timeout` (60s, connect), `upload` (`src`, `dest`, `mode`; SFTP, file or directory), `strict_host_key` (**default true**), `known_hosts`, `become`.

**`winrm`:** `github.com/masterzen/winrm`. `smnsjas/go-psrp` v0.2.0 did not build against `go-psrpcore` in March 2026, so do not add it; note that in `go.mod`. `hosts`, `command`, `user`, `password`, `auth` (`basic`, `ntlm`, `kerberos`), `protocol` (**default https**), `port` (5985/5986), `timeout`, `ca_file`, `parallel` (true), `use_cmd`, `fail_on_stderr`, `fail_on_ps_errors` (true: non-zero exit fails), `upload` (`src`, `dest`, `chunk_kb` 8, base64 chunks), `realm`, `krb5_conf`, `spn`, `ccache`, `become`. A script over 6,000 bytes is uploaded as a temporary `.ps1`, run and removed. There is no option to skip certificate checks, and `basic` over plain HTTP is refused.

**`become` for `ssh`:** `enabled`, `method` (`sudo` default, `su`, `doas`, `pbrun`), `user` (root), `flags` (`-n` for sudo; dropped when a password is given), `password` (sudo only). No change when the connecting user is already the target. An unknown method is an error, never a run without escalation. Quote with one shell-escape function. The password goes to `sudo -S` over the SSH session's stdin, never into the command line.

**`become` for `winrm`** (a Scheduled Task, so the process has credentials for a second hop): `enabled`, `user` and `password` (default: the connection's), `run_level` (`highest`, `limited`), `timeout` (30m), `task_name`. Write a wrapper script into a per-run directory that only that account and Administrators can read, register and start the task, poll until it ends, read all output streams and the real exit code from files, then delete the task and directory on every path, including cancel. The password must not appear in any process command line, script file or log: `-EncodedCommand` and `schtasks /RP` both put it on one, so send it to the registering script over WinRM stdin. Not with `use_cmd`.

### Plan mode

No step executes. The result lists layers, jobs and steps with retries, and for `helm` a diff of the rendered manifests against the live release, and for `kube-apply` a server-side dry-run diff. A cluster that cannot be reached is noted, not a failure. Secret values are masked in diffs.

### Result

`output` (sealed) holds `{"workflow","layers":[...],"steps":[{"job","step","uses","status","attempts","duration_ms","error"}],"outputs":{}}`, truncated by dropping the oldest step output first. Events (`run`, `layer`, `job`, `step` started, completed, failed, retry, ignored) also go to the agent's JSON log with job id, never with parameters, outputs or `with` values. Errors read `<component>: <action>: <detail>`.

### What this leaves out from the earlier prompts

`remote-appdeploy` (it copies the binary to another host and runs it there, outside any signed job; put an agent on that host and send it a job), notification hooks (the backend has the signed result and notifies), agent-side SOPS/age (moved to `jobctl`), and the CLI commands `run`, `--set`, `--set-file` and `--log-file`. Report these in `v2/REPORT.md`.
