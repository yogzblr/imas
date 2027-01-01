# Payload contracts

The contracts of this build, merged from the stream notes (`docs/contract-*.md`).
`BUILD.md` states the wire formats; this file says where the build **differs from
it, extends it, or had to choose** because it says nothing. The JSON Schemas in
`schemas/` are what the agent enforces before anything runs.

## Records

| Record | Direction | Protection | Defined in |
|---|---|---|---|
| `job.v1` | backend to agent | Ed25519 over canonical JSON (RFC 8785); payload sealed with HPKE | `BUILD.md` Contracts; `internal/envelope` |
| `job-result.v1` | agent to backend | sealed to `result_key`, signed by the agent | same |
| sync request and response | agent and backend | mTLS; files and manifests signed | `BUILD.md`; `internal/configsync/wire.go` |
| `update.v1` | backend to updater | sealed to the updater; manifest signed by a release key | below; `internal/updater` |

A reader of `job-result.v1` refuses a record that is not exactly its fields: a
key twice, an unknown key or one in another case, at any depth, or anything after
the object.

Payload schemas: `schemas/action-{shell,http,run_sql,goss}.json`,
`schemas/appdeploy.json`, `schemas/cancel.json`.

## The main differences from `BUILD.md`

Additions:

- `shell` has a `shell` field (`powershell` or `cmd`, Windows only).
- `http` has `ca_pem`, `body_contains` and `extract`; `run_sql` has `max_rows`
  and `max_bytes`.
- A structured result of an action is in the sealed body's `output`.
- `template` renders files with the workflow context; `config-patch` has
  `json_value`; `kube-rollout` has `kind`; `helm` has `repo_url`.
- The sync request has `reason`.
- `agent.json` has `group`; collector commands are argument lists, with
  `{dir}`, `{file}` and `{main}` placeholders.

Narrower than it says:

- Every `appdeploy` step's `uses` must be in the agent's allowlist, not only
  `appdeploy`.
- `helm` does not take `repo/name`; a remote chart needs an exact version or a
  digest.
- A kubeconfig with an `exec` or `auth-provider` user,
  `insecure-skip-tls-verify`, or a field that names a file on the host
  (`tokenFile`, `client-certificate`, `client-key`, `certificate-authority`) is
  refused.
- Some `goss` resource types are refused on Windows (`mount`, `kernel-param`: there
  is nothing of that kind on Windows to check, so a check for one is a mistake).
  A `service` that does not exist fails its `running` and `enabled` checks on every system, whatever they say.
- A bundle may hold no link at all.
- There is no `ssh` or `winrm` action: the agent ships no tool for reaching
  other hosts. A workflow that names one is refused before any step runs.
- Only the component `agent` can be updated.

Different:

- A workflow is read as YAML before templates are rendered into its fields, not
  rendered as text first (see "Templates").
- `manifests` in a sync response carries exactly two manifests (the tenant's and
  `*`), each signed alone; "the merged manifest list" is their merge.
- `agent_stats` is sent in full: `uptime_s`, `restarts` (kept on disk),
  `last_exit` (null, `watchdog`, `limit`, `update`, `crash`, `stop`),
  `rss_bytes`, `handles`, and `limits_not_applied` when a limit was asked for
  and could not be set, and `problems` (`stats_file`,
  `limit_exit_undetectable`, `watchdog_lock_failed`) (docs/contract-H.md).
- Before its first sync the agent reports `state` `applied` with `hash` `""`.
  A backend must compare `hash`, not only `state`.
- `run_as` works on Linux only. On Windows it is not supported, by decision
  (1 January 2027): a job that sets it fails with `user_switch_failed` and
  nothing runs. There is no stored-password or LocalSystem mode.
- A child's environment is fixed and minimal (`docs/A.md`). On Windows it
  keeps PowerShell's module analysis cache (`PSModuleAnalysisCachePath`),
  which `BUILD.md` does not mention; without it each PowerShell job stalled
  for 20 to 30 seconds on a GitHub runner.

The rest of this file is the detail, stream by stream.

## Jobs, payloads, allowlist, configuration, jobctl

Choices made where `BUILD.md` says nothing. Each is the narrower one.

### Allowlist

- `allowed_actions` in `agent.json` is one list. A job of type `action` needs its
  action in it. An `appdeploy` job needs `appdeploy` in it, and **each step's
  `uses` must be in it too**. A workflow therefore cannot use `shell` on an
  agent that does not allow `shell`.
- `cancel` is not subject to the allowlist.

### Payloads

- The schemas in `v2/schemas/` are what the agent enforces, before anything
  runs. Unknown fields, repeated keys, keys differing only in case and trailing
  data are refused. Errors name fields and rules, never values.
- `shell`: `command`, `dir`, `env`, and `shell` (`powershell` or `cmd`, Windows
  only).
- `http`: `method`, `url`, `headers`, `body`, `timeout_seconds`, `ca_pem`
  (replaces the system roots), `expect_status`, `body_contains`, `extract`
  (name to gjson path).
- `run_sql`: a MySQL DSN with `allowAllFiles` on is refused.
- `run_sql`: `driver`, `dsn`, `query`, `params` (scalars only), `max_rows` (at
  most 100000), `max_bytes` (at most 1 MiB).
- `goss`: `gossfile` (YAML text), `vars` (object).
- `appdeploy`: `mode` is required. `sha256` is required for `inline` and `url`
  and refused for `git` and `oci`. `url` and `git` must be `https://`.
- Structured results of `http`, `run_sql` and `goss` are in the sealed body's
  `output` field. If the body is too large, stdout and stderr are cut first and
  `output` is then dropped whole, with `truncated` set.

### Lanes

A target is required for `cancel` and refused on executor jobs. A job that breaks
a lane rule is refused: no result is written.

### Configuration

- `agent.json` refuses unknown fields. Relative paths are resolved against its
  directory.
- `group` is a field of `agent.json`: the sync signatures cover the agent's own
  group.
- Collector commands are argument lists, never shell strings. `{dir}` is the
  directory of the set being checked; an argument containing `{file}` is
  repeated per file.

### jobctl

- A spec is YAML: `type`, `timeout_seconds`, `run_as`, `target`, `payload`,
  `bundle_dir`. Unknown fields are refused.
- `-secret` takes only `name=@file`. One trailing newline is removed. age files
  need `-identity`; SOPS files use SOPS's own key settings. A file that looks
  encrypted and cannot be decrypted is an error.

## Runtime: child environment, serve, cancel, run_as, service

Choices made where `BUILD.md` says nothing. Each is the narrower one.

- **Child environment.** Minimal and fixed, see `A.md`. `agent.ChildEnv` is the
  one place that builds it. A job's `shell` `env` is added to it, and the
  child's environment is never read from the agent's. Windows copies only
  machine-wide variables (`SystemRoot`, `ProgramFiles`, ...) from the agent.
- **Inbox files.** `*.json` is a complete record; others are ignored. The
  record is routed by its unverified `lane` and then verified; a record whose
  signed lane differs is refused.
- **Refused files are deleted.** A record that fails verification, or was
  already taken, is removed from the inbox with a log line and no result.
- **Result lost.** If the result cannot be written, the inbox file stays; the
  `seen` record refuses a second run.
- **Sweep.** A job holds a lock under `<state_dir>/joblocks` while its
  directory exists. A sweep, in this process or another, leaves a locked
  directory alone.
- **Cancel.** The cancel waits (up to 30 s) until the target has ended and its
  directory is gone, then reports `succeeded`. A target that is still waiting
  for the lock counts as running: it ends without running, with status
  `cancelled`. A cancel is refused as not running (`not_running`) if job id or
  attempt differ from the job in hand. That job id and attempt will then never
  run: the agent records it, and if the job arrives later (it was waiting behind
  another one) its result is `cancelled`. A cancel has no allowlist entry and
  takes no lock.
- **Expiry.** A job whose `exp - nbf` is more than 24 hours
  (`max_job_validity_seconds` in `agent.json`) is refused. `nbf` and `exp` are checked when the job is taken, and `exp`
  again after the wait for the lock. A job that expired while waiting does not
  run; its result is `failed`.
- **Agent shutdown** cancels the running job; its result has status `cancelled`
  and the error "agent is stopping".
- **`run_as`** is a user name resolved with the system's account database. A
  user equal to the agent's own account needs no switch. `run_as` never falls
  back to the agent's own rights.
- **Stopping the child** is by closing its stdin (so output so far comes back),
  then a kill of the whole tree after 10 s.
- **The whole tree** is killed on timeout, cancel and job end, including
  processes that called `setsid` or were orphaned. A job cannot leave a daemon
  behind by forking; hand it to the service manager (`systemctl start`,
  `systemd-run`, a Windows service or scheduled task).
  - Linux with a writable cgroup v2: each job's executor runs in its own cgroup
    below the agent's, killed as one (`Delegate=yes` in the unit). Only a
    process running as root can move itself out.
  - Linux without one (cgroup v1 only, a container with a read-only cgroup
    tree, an agent that is not root and has no delegation): the executor is a
    child subreaper and kills the tree under it, read from `/proc`. The agent
    logs this once. Two cases are then not covered: a job that kills its own
    executor leaves orphans behind, and a `run_as` job cannot be stopped from
    killing a process it raised to another user.
  - An `appdeploy` step that times out kills its live tree at once; a process
    it had already orphaned dies when the job ends. A step that ends normally
    kills its process group, as before.
  - Windows: the Job Object, as before.
  - Other Unix systems (not a release target): the process group only.
- **The updater is never started by the agent**, so none of this reaches it: it
  stops and starts the service from outside. A job that starts `updater` itself
  must hand it to the service manager, or it dies with the job.
- **Windows `shell`** uses a script epilogue to return the exit code of a
  native command. A native command that failed earlier, followed by a cmdlet
  that succeeded, reports the earlier code.
- **Service name** matches `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`; the executable
  path is absolute.
- **`job_dir`** is created 0711, job directories 0700.

## http, run_sql, goss

Choices made where `BUILD.md` and `docs/contract-0.md` say nothing. The schemas
in `v2/schemas/` are unchanged.

### http

- Default timeout 30 s when `timeout_seconds` is absent; default expected status
  is any 2xx when `expect_status` is absent.
- Output `{"status","body","truncated","extracted","duration_ms"}`. On a failed
  expectation the job fails and the same output is still returned.
- `extract` values are the gjson value as a string (`"true"`, `"1"`, raw JSON
  for objects). A missing path fails the job.
- A `Host` header sets the request's host.
- Redirects: see `docs/B.md`.

### run_sql

- Output as in `contract-0.md`: `rows`, `row_count` for a query, `rows_affected`
  otherwise, with `truncated` and `duration_ms`. `rows_affected` is omitted if
  the driver cannot say.
- Query or exec is decided by the statement's first keyword (list in `B.md`).
- `max_bytes` bounds the JSON encoding of the rows, not the whole output.

### goss

- Output `{"passed","report","truncated"}`; `report` is goss's `json` output
  format with `sort`.
- Resource types `mount` and `kernel-param` are refused on Windows (a failed
  job, nothing run); `port`, `package` and `service` are checked by the agent
  itself there (`docs/B.md`).
- The gossfile is written to a temporary directory for the duration of the
  call; variables never are.

## appdeploy engine and local actions

Choices made where `BUILD.md` is silent, and every place this build differs from
or extends it. Each is the narrower choice.

### Bundles

- `inline`, `url`, `git` and `oci` are all implemented. `url` and `git` take
  `https://` only; `url` follows redirects only to `https://`, and a request
  carries no credentials. A wrong or missing `sha256` stops the job before
  anything is unpacked.
- A bundle may not hold a link of any kind. `file unarchive` may extract
  symbolic links whose target stays inside the destination (release archives
  have them); hard links, devices and links that leave are refused in both.
  "Stays inside" is judged on the disk, following links that are already there
  (`a -> .` with `b -> a/..` leaves), and every link in the destination is
  checked again after the last entry. A refused archive's links are removed;
  files already unpacked stay. A link that led out of the destination before
  the step is left alone.
- A later step of the same job that writes by a path into an unarchived
  destination (`file`, `download`, `template`, `config-patch`, `git`) fails if
  the path leads out of it through a link. `shell` is not restricted this way.
- `git`: the commit must be a full hash. The commit is fetched alone when the
  server allows it, otherwise the branches are fetched. The `.git` directory is
  removed and the tree must hold only files and directories.
- `oci`: anonymous access only; the manifest must be addressed by `sha256`, hold
  exactly one layer, and the layer must be `application/vnd.oci.image.layer.v1.tar+gzip`.
  There is no way to give registry credentials. Not run against a real registry
  (the test registry is a local fake).
- Limits: inline 5,000,000 bytes, url 128 MiB, layer 128 MiB, 100,000 entries
  and 1 GiB unpacked.

### Parameters and secrets

- A secret must be declared in the manifest as a `string` parameter and may not
  also be given in `params`. An undeclared parameter is refused.
- Values given by the payload: `int`, `bool`, `string` and `list`. A string for
  an `int` or `bool` parameter is converted; a `list` given as a string is split
  on commas.
- Every error, log line, report field and plan text is passed through the job's
  masker. Secrets reach the child only through the payload; no secret is written
  to disk by the engine. A secret that a step writes into a file (a `template`
  with the secret in it, a `shell` command) is the job's own act.

### Templates

The workflow file is **read as YAML first**, and templates are then rendered
into the strings it holds, one string at a time. Rendered text is never read as
YAML, or as a template, again. So no value, however a template reaches it
(`params.p`, `params.get(...)`, `params.items()`, a built-up key,
`| b64decode`), can add a job, a step or a field. This differs from BUILD.md,
which has the whole file rendered before it is parsed.

- **The file must be YAML as written.** A value that starts with a template is
  quoted (`path: "{{ params.dir }}"`). A block tag (`{% if %}`, `{% for %}`)
  works inside one string; it cannot surround lines of the file, so jobs and
  steps are made conditional with `when` and repeated with `for_each` (below).
  A `list` parameter cannot be spliced into a list field (`{{ }}` produces
  text).
- A step's `with` is rendered just before the step runs, with `params`,
  `steps`, `manifest_dir` and `env`. A key of a map below a field may be a
  template; a field's name may not, and two keys that render to the same text
  fail the step.
- `name` (workflow, job, step), `retries`, `ignore_errors`, `retry_delay` and
  `timeout` may be templates of `params`, `manifest_dir` and `env`. They are
  rendered once before anything runs. **Secrets, `steps` and `item` are not
  available there**, since names are logged and reported.
- `uses`, `needs` and `output` may not be templates: they say what runs and in
  which order.
- A template in a `with` that does not parse, or a block tag that uses `steps`,
  is found before any step runs.
- To write the literal text `{{ x }}` into a `with`, use
  `{% raw %}{{ x }}{% endraw %}`, or set `template_delimiters: alternative` in
  the manifest, which makes `{< >}`, `{<% %>}` and `{<# #>}` the delimiters and
  leaves `{{ }}` as text.
- Undefined values are errors. `include`, `extends`, `import` and `from` do not
  exist, so a template can read no file; `file_content` reads inside the bundle
  only.
- `{{ }}` always produces text. Actions in this package convert a string to a
  number or boolean field and a number to a string field; `config-patch` takes
  typed values from `json_value` (below).
- `steps.<key>` is the step's stdout, parsed when it is a JSON object or array
  (`steps.<key>.<field>`); other output stays text. It is never rendered.
- gonja: a conditional expression nested in another must be in parentheses.
  `'a' if x else 'b' if y else 'c'` is a parse error (never a wrong answer);
  write `'a' if x else ('b' if y else 'c')`. Tested in `tmpl/tmpl_test.go`.
- `indent(n)` indents every non-empty line (the Helm behaviour, not Jinja's
  skip-the-first-line); `nindent(n)` starts with a newline. `trim` removes all
  surrounding white space.

### when and for_each

**Extension** of `BUILD.md`. Neither can add a job, a step or a field.

`when`, on a job or a step, is `true`, `false`, or a template that renders to
one of them (any case). A bare expression (`when: params.on`) is refused. What
it renders is only compared with the two words; it is never read again. It sees
`params` (secrets too), `steps`, `manifest_dir`, `env` and, on a `for_each`
step, `item`. A job's is read when the job would start; a step's just before the
step, once per item. A `when` that cannot be rendered or gives anything else
fails the job, **even with `ignore_errors`**, and its error does not quote what
was rendered.

`for_each`, on a step, names a list, written without delimiters:
`params.<name>` (declared as `list`) or `steps.<output>[.<field>...]` (a number
indexes a list). The output must be set by an earlier step of the same job or
by a job of an earlier layer. The step runs once per item, in order, one at a
time, with the item as `item` in its `with`, its `when` and the files its
`template` action renders. `retries` and `timeout` apply to each item. A
failure stops the remaining items unless `ignore_errors` is set. `item` is a
value like a parameter: nothing in it is read as YAML or as a template, so
quote it in a command as you would a parameter. `uses`, `output` and the step's
other fields are the same for every item, and every run is held to the
allowlist. A list that is missing, is not a list or has more than 1000 items
(or takes the run past 10,000 steps) fails the job, even with `ignore_errors`.

The output of a `for_each` step is a list with one entry per item that ran, in
order, so it is shorter than the input when `when` skips items, and it is `[]`
when the input is empty or every item is skipped.

**A skipped step's output is not set.** It is not `""` or null, so that a
command is not run with a hole in it. A `with` or `when` that uses it fails like
any undefined value; write `steps.<key> is defined`, `'<key>' in steps` or
`| default(...)` where it may be absent. A `for_each` over it is skipped too,
and its own output is not set either. (A list or map written inside a template,
`[steps.x]`, does not fail on an unset value: gonja puts in an empty or
`Undefined` entry.)

**A skipped job's dependents are skipped**, and theirs, and their `when` is not
read. A job is skipped when its `when` is false or a job it needs was skipped.
A job whose `when` holds but whose steps were all skipped is **not** skipped:
its dependents run. So to make work optional without stopping what comes after
it, put `when` on the steps, not on the job. Skipping is not a failure.

### Actions

- `shell`: `sh -c` on Unix; `powershell.exe -NoProfile -NonInteractive -Command`
  on Windows. The environment is the minimal one the engine builds plus the
  step's `env`. The process leads its own group (Unix) or is ended with
  `taskkill /T` (Windows) when the step ends; the job's Job Object (the runtime's) is
  the backstop. A failing step's error holds the exit status and the last line
  of stderr (at most 300 bytes), masked.
- Masking comes before cutting, everywhere output is cut. Where a capture was
  already cut at its source, a secret's partial start at the cut end is replaced
  with `***`. A step's and the job's error text is at most 2000 bytes, cut after
  masking.
- `http`, `run_sql`: the step's `with` is the agent action's arguments and the
  step output is that action's result as JSON. They are the agent's own
  `http` and `run_sql`. Header values and the DSN are added to
  the masker.
- `download`: `https` only, no credentials in the URL, redirects only to
  `https`, and `headers` are dropped on a redirect to another host. The file is
  written beside the destination and renamed after the checksum matches.
  `checksum` is optional, as in `BUILD.md`; the step output records the SHA-256
  it computed. Limit 4 GiB.
- `file`: relative paths start in the bundle (`dest` too). A relative `src` is
  read through the bundle's root, so `..` and links cannot leave it. `mode` is
  octal text (`"0755"`) or the number YAML gives for `0755`; a number above 0777
  is refused as a likely decimal mistake, and setuid, setgid and sticky are not
  supported. `remove` refuses a filesystem root and the bundle directory.
  `chmod` is an error on Windows. `archive` writes zip and tar.gz.
- On Windows an archive entry whose name is a device (`CON`, `NUL.txt`, ...),
  holds `:` or another character Windows refuses, or ends in a dot or a space
  is refused.
- Archives are limited in entries, the directories implied by entry names
  included, and in unpacked size.
- `git`: `https` only, `go-git`, no `git` binary and no host git configuration.
  A repository holding a symbolic link that leads out of `dest` is refused and
  removed, and later steps may not write through a link out of `dest`.
  `ref` may be a branch, a tag, a `refs/` name or a full commit hash; `depth`
  defaults to 1. `dest` must be empty or new. The step output is
  `{"commit","dest"}`.
- `template`: **extension** of `BUILD.md`: files render with the same context as
  a `with` (`params`, `steps`, `manifest_dir`, `env`) plus `vars`, using the
  manifest's delimiters. A new file gets mode 0600 because it may hold a secret;
  an existing file keeps its mode.
- `config-patch`: YAML keeps comments, order, quoting of text and the file's
  indent; JSON keeps the layout of what it does not touch (a new key is
  appended in compact form); TOML loses comments. A path is `a.b[0].c` with `\.`
  for a dot. `index == length` appends; further is an error. Deleting a missing
  path is not an error. **Extension:** an operation takes exactly one of `value`
  (text stays text), `json_value` (a JSON document, typed), or `delete: true`.
  The file must exist. An operation list that changes nothing leaves the file
  untouched, and a failing list changes nothing.

### Result

`output` is `{"workflow","mode","layers","steps","outputs"}`. Besides
`succeeded`, `failed` and `ignored`, a step's status can be `skipped`,
`cancelled` and, in plan mode, `planned`. A `skipped` row has a `reason` when
`when` or `for_each` skipped it (its own, its job's, or a needed job's) and none
when a failure or cancel came first. A `for_each` step has one row per item,
with `index` (from 0), and logs and errors call it `name[index]`; until its list
is read, or if it has no items, it has one row without `index`. A step row has
`retries` and, in plan mode, `plan`, `reason` and `item`. `outputs` holds each output key's
stdout (for a `for_each` step, a list of them); the oldest is dropped first when the whole is over 1 MiB and
`truncated` is set. The job's exit code is 1 and `error` names the first
failing job and step when any step failed.

### Plan mode

Nothing runs. The actions here do not implement `registry.Planner`, so a plan
of a bundle that uses only them lists layers, jobs, steps and retries and
nothing more. A step whose `with` needs an output of an earlier step is listed
with a note. `helm` and `kube-apply` show diffs through `Planner`.
The mode, bundle, allowlist and `with` checks run exactly as in run mode.

A `when` that does not use `steps` is decided as in a run, and a false one shows
`skipped` with its `reason`; a skipped step with an output says the output is
not set, and dependents of a skipped job show `needs job "X", which was
skipped`. A `for_each` over a parameter is listed once per item, with the item
(masked, cut at 200 bytes) in `item`. What depends on an output is `planned`
with a `reason` that says so: a `when` that uses `steps`, what follows from it,
and a `for_each` over an output, which is one row. A template that reads
`steps` is never rendered in a plan, not even to test whether an output is
defined.

### Allowlist

Every step's `uses` must be in the agent's `allowed_actions` (the
rule); that is checked for all steps before the first runs.

## windows_shell

Quoting. A value put into a command must be quoted by a filter. In a step that
PowerShell reads (`windows_shell`, and `shell` on Windows) `quote` and `squote`
both make a PowerShell verbatim string. Elsewhere `squote` makes a POSIX single
quoted word, and `quote` a double quoted one, or a single quoted one if the value
holds `$` or a backtick. `psquote` always quotes for PowerShell: use it in a
`.ps1` file rendered by `template`.

The agent has no `ssh` or `winrm` action, even if `allowed_actions` still names
one: such a step is an unknown action, found before the first step runs.

- Local PowerShell only, on Windows; elsewhere `Check` refuses the step.
- `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <script>`;
  the script is a file in the job's work directory (UTF-8 with BOM), removed at
  the end. The cancel kills `powershell.exe`; grandchildren are removed by the
  Job Object that the runtime puts around the whole child process.
- The exit code is that of the last command (`exit N` of a native command, 1 for
  a cmdlet error). A serialized error stream (CLIXML) is turned back into text.
- Errors read `appdeploy: windows_shell: <detail>` and pass through the job's
  masker. Each output stream is cut at 1 MiB.

## Kubernetes and helm

Choices made where `BUILD.md` says nothing or is ambiguous.

### Both actions with a plan

Only `kube-apply` and `helm` implement `registry.Planner`. The other actions
change something directly, so the engine lists them in a plan without a diff.

### kubeconfig

- A path (absolute, or relative to the bundle and not leaving it) or inline YAML
  (anything with a newline, or that starts `apiVersion:`). Inline content stays
  in memory, including for helm, which gets it through an in-memory REST client
  getter.
- **Refused:** a user with `exec` or `auth-provider` (they run a program, which
  the action list does not cover) and a cluster with
  `insecure-skip-tls-verify`. There is no way to turn either on.
- **Refused:** `tokenFile`, `client-certificate`, `client-key` and
  `certificate-authority`, in a kubeconfig of either form. Only inline data is
  used (`token`, `client-certificate-data`, `client-key-data`,
  `certificate-authority-data`). A host kubeconfig that points at certificate
  files, such as a kubelet's, is refused too.
- **Refused:** a cluster whose `server` is not an `https://` URL.
- Tokens, passwords, client keys and inline content are added to the masker
  before anything can fail.

### Arguments

- Integers and bools may arrive as text (`"3"`, `"true"`), since a rendered
  template is text. Other types are errors, and the error never quotes the value.
- `kube-resource`: `spec` / `spec_file` is the **whole object** (`apiVersion`,
  `kind`, ...), and its kind must match `kind`. `patch` is a strategic merge
  patch (the kinds are all built in). `get`/`list` of Secrets return the values
  as stored and register them with the masker.
- `kube-apply`: manifests are bundle-relative files or `https://` URLs (at
  most 5 redirects, none to http, no `Referer`; no TLS skip, 10 MB cap). Namespaces and CRDs apply first.
  Server-side apply forces conflicts (the job is the owner); `server_side:
  false` creates or replaces. A namespaced object with another namespace than
  `namespace` is an error.
- `kube-rollout`: extension `kind` (`deployment` default, `statefulset`,
  `daemonset`); `pause`, `resume` and `undo` are for deployments only.
- `kube-pod-restart` refuses a pod with no controller, since deleting it would
  not restart it.
- `kube-logs`: output is capped at 1 MB; a `fail_on_patterns` match fails the
  step without quoting the line.
- `kube-port-forward`: with `http_check` the forward ends after the check; with
  none it stays for `duration`. Local port 0 picks a free port.
- `kube-node drain` cordons first, then evicts; `grace_period` 30, 10 minute
  limit.

### helm

- `chart`: a directory or archive in the bundle, an `oci://` reference, or a
  chart name with the extension `repo_url` (https). **`repo/name` is not
  supported**, since the agent has no repository list.
- **Remote charts must be pinned**: an exact version (not a range or tag) or an
  `@sha256:` digest, in the spirit of the bundle rule.
- A repository's index and chart are fetched over `https` only, redirects and
  the chart's URL in the index included. Where the index gives a digest, the
  chart must match it. The system roots are used.
- `install` and `upgrade` are both upgrade-or-install. Merge order: `values_files`
  (in order), `values`, `set` (a map or `name=value` list, as `--set`).
- `wait` waits for the resources (kstatus watcher); otherwise only for hooks.
  The release store is helm's usual Secret driver.
- Helm's repository, registry and cache paths are inside the job's work
  directory, not the host's home.
- Plan: renders with a server dry run (client dry run if that fails or the
  cluster is unreachable, with a note) and diffs per object against the stored
  release. Hooks are not diffed. Nothing is stored.

### Added at integration

- `kube-apply` plan: a new object in a namespace that does not exist yet is
  shown as "would be created" from the manifest as written, with a note that the
  server has not checked it (a server dry run cannot go into a missing
  namespace).

## Collector configuration

Choices made where `BUILD.md` says nothing or where a collector's real behaviour
forced one. Each is the narrower option.

### Wire

- `version`, `counter` are JSON integers. `signature` is base64 (standard, with
  padding), 64 bytes, as in the job envelope. `not_after` is RFC 3339.
- **`manifests` carries exactly two manifests**: one for the agent's own tenant
  and one with `tenant` `"*"` for the shared files. **Both are in every 200
  response.** A set with no files is sent as a signed manifest with an empty
  `files` list, never left out, so a server without the signing key cannot drop
  a tenant's overrides or the shared files. A response missing either is
  refused. Each is signed alone, lists only its own tenant's files, and has the
  agent's group. The agent merges them (a tenant file replaces a shared file of
  the same collector and name) and hashes the merged list. The text of BUILD.md
  says "the merged manifest list", which this reads as "the lists of the
  manifests, merged".
- A file's `tenant` is the manifest it belongs to. `files` holds every file of
  both manifests, shared ones included, and **exactly** those: a file no
  manifest lists, or a listed file not sent, or one whose version or sha256
  differs from its entry, refuses the whole set.
- Files or manifest entries for a collector the agent did not list in its
  request's `collectors` refuse the set.
- The set hash is checked after the merge and must equal the response's `hash`.
- Limits: 500 files, 1 MiB per file (decoded), 32 MiB per response.
- **Extension to the request:** `reason` (string, omitted when empty). It says
  why the last response was refused (`rejected: ...`, `expired manifest`), since
  no collector owns that failure. `collector_status` is always present, with an
  entry for every installed collector.
- `agent_stats` is sent in full (see the note above and docs/contract-H.md).

### Verification and what is remembered

- Order: manifest signatures, then expiry, then counters, then file signatures,
  content and versions, then the exact match, then the hash. An expired
  manifest is reported as `stale` **only if its signature is valid**; otherwise
  it is just refused.
- Expiry uses the agent's clock. `server_time` is not used.
- Remembered on disk (`<state_dir>/configsync/state.json`, replaced atomically):
  highest file version and its sha256 per `<tenant>/<collector>/<name>`; highest
  manifest counter and a hash of its file list per `<tenant>/<group>`. All of
  it is keyed by tenant, never by agent or group alone. It is updated once a
  response has passed verification (also one that changes no file), before it is
  applied, so a set that fails to
  apply cannot be replayed at a lower number either.
- A lower counter or version is refused. An **equal** one is accepted if it
  carries the same file list or content (a re-signed manifest with a later
  `not_after`), and refused if not.
- A state file that exists but cannot be parsed stops the loop: starting empty
  would forget the highest numbers.
- `hash` in the request is the hash of the last set that was verified and
  tried, whether or not it applied. It is `""` while a set is being applied,
  and stays so if the agent stops before every collector has had it (waiting
  for the lock included), so that the server sends the set again. A set that was *refused* does not change
  it, so the server keeps sending it and the agent keeps refusing it at the
  normal poll rate, and reports `failed` with the reason.

### State and health reported

- `state` is `applying` during an apply, `applied` when every collector
  applied, `failed` when any did not or when a set was refused, `stale` when the
  last manifest had expired. A collector's `state` uses the same words.
- `last_good_hash` of a collector is the set hash at which that collector last
  applied (or was found unchanged). A collector that was left alone because its
  files did not change still moves to the new set hash.
- `health` is measured at every poll by running the collector's health step.
  `stopped` is for a program that cannot be started and a connection that is
  refused; `unhealthy` is anything else that fails.

### Applying

- `agent.json` `collectors.<name>`: `config_dir`, `validate`, one of `reload` or
  `restart`, `health`, `timeout_seconds` (default 30; each step's limit, and
  how long health may take to come up after a reload). Steps are commands (no
  shell) or HTTP requests (2xx is success, no redirects).
- A collector's directory is replaced as a whole: written to `<dir>.new`,
  validated there, the live one moved to `<dir>.last-good`, the new one moved
  in, reloaded, health polled once a second. On any failure the last good
  directory is moved back and the collector reloaded again. The `.new` and
  `.last-good` names sit beside `config_dir`, so its parent must be writable.
  The new directory and its files take the
  permissions (and on Unix the owner) of those they replace; a new file takes the
  directory's read and write bits. `.last-good` is kept after success, until the next switch, which removes it
  before it records `applying`.
- Files are compared with the live directory (content hashes, not state): a
  collector is reloaded only when its files differ.
- An empty set for a collector with files: the directory is replaced by an
  empty one without validation (there is nothing to validate) and the collector
  is reloaded.
- A crash is recovered from at the next start: a leftover `.new` goes; a
  missing live directory comes back from `.last-good`; a collector recorded as
  `applying` is put back on its last good set, reloaded, and reported `failed`
  with "interrupted". Because that set's hash was already recorded as tried,
  the server is not asked to resend it.
- The apply holds `lock.Shared(lock_file)`. The sync loop itself does not hold
  it between polls, so an updater waiting for the exclusive lock waits only for
  an apply in progress.
- Polling: 60 s (or `sync.poll_seconds`) plus up to 10% jitter, a random first
  delay up to one interval, exponential back-off to 15 minutes after any answer
  that is not 200 or 204 or any transport error, and one immediate poll after
  an apply. A refused set is not a transport error and does not back off.

### Collector commands (checked against Fluent Bit v5.2.2, Alloy v1.23.0, OpenTelemetry Collector v0.167.0)

- **Fluent Bit: `--config` given twice uses only the last file**, and `--dry-run`
  then reports success for a set whose first file is broken. The command must
  therefore validate one file that includes the rest. The placeholder `{main}`
  in a validate command is a file written beside the staging directory with one
  `@INCLUDE <path>` line per file, in name order; use
  `fluent-bit --dry-run -c {main}`. (Paths with whitespace are refused.) The
  live collector's own main file includes `<config_dir>/*.conf`.
- Fluent Bit reloads on SIGHUP (`Hot_Reload On`). A *failed* reload (a config it
  rejects) is logged and ignored and the old one keeps running, so the health
  check cannot show it; the dry run beforehand is what catches that. Its health
  endpoint (`/api/v1/health`) needs `Health_Check On`.
  `POST /api/v2/reload` did not complete reliably (empty reply) and is not used.
- **Alloy:** `alloy validate <dir>`; reload `POST /-/reload`, which answers 400
  when the new set does not load; health `GET /-/healthy`, which answers 500
  ("unhealthy components: ...") while a component that evaluated badly is
  running. **A set that builds only partly** (a component that fails at
  evaluation, for instance a `local.file` on a missing path) is reported by the
  reload as 400 and leaves the other components running; `/-/ready` stays 200.
  The agent treats the 400 as a failed reload, restores the last good set and
  reloads it; `/-/healthy` is 200 again afterwards. Use `/-/healthy`, not
  `/-/ready`, as the health step.
- **OpenTelemetry Collector:** `otelcol validate --config={file}` (repeated per
  file; merged in name order, which was checked: a later file completes an
  earlier one). It has no reload endpoint: SIGHUP re-reads the *same list of
  files*, so a set whose file names change needs `restart`, with a service
  wrapper that lists the directory. The `health_check` extension has to be in
  the set or the collector's own config.

### jobctl

- `jobctl config -dir <d> [-shared-dir <d>] [-counter n] [-version n] [-valid
  d] [-fault f] -out set.json`: files are `<d>/<collector>/<name>`. The output
  is the body of the 200 response. `-version` applies to every file.
- Faults: `bad-signature`, `missing-file`, `extra-file`, `old-counter` (the
  counter is `-counter` minus one), `unknown-key`, `wrong-group`,
  `wrong-tenant`, `expired`.
- `jobctl serve-sync -set set.json [-addr 127.0.0.1:8443] [-log f]
  [-ready-file f]`: mTLS (client certificate required, signed by the test CA).
  The identity is the certificate's URI SAN; a certificate for another agent
  gets 403, as does a request whose `agent_id` differs. The set file is read on
  every request. 204 when `hash` equals the set's hash, 200 otherwise.
- Both use `configsync.Build`, so the agent and the test backend share the
  signing code. The independent anchor is `TestSetHashVectors` (hash vectors
  from BUILD.md); the canonical JSON of a signature is the same `canon` the
  jobs use.

## Configuration and key files

`agent.json`, `updater.json` and the sync `key_file` hold secrets: nobody else
may read or write them (Unix mode 0600; on Windows no access for anyone but the
owner, Administrators and SYSTEM). The sync `cert_file` and `ca_file` and the
updater's `ca_file` may be read by others but not written. Both programs refuse
to load a configuration that breaks this.

Each of these files, and every folder above it (along the path as written and
where its links lead), must be owned by root or the account the program runs as
(Windows: Administrators, SYSTEM, TrustedInstaller or that account) and must not
be writable by anyone else. On Unix a folder with the sticky bit, such as
`/tmp`, is accepted. On Windows the folder that holds the file may not be added
to by others, and folders further up may not let others remove or replace what
is in them. `jobctl init` restricts the folder it writes to.

## Updates

BUILD.md gives the manifest fields but not its framing. Choices:

- `update.v1` = `{"version":1,"tenant","group","sealed":{alg,key_id,enc,ciphertext}}`.
  The sealed plaintext is the signed manifest JSON. HPKE as for jobs (X25519,
  HKDF-SHA256, AES-128-GCM), `info` empty, AAD = canonical JSON of
  `{"purpose":"update.v1","tenant","group"}`.
- Manifest `version` is the format version (1). The signature is Ed25519 over
  canonical JSON of every field except `signature`; `key_id` selects a release key.
  Unknown fields are refused even when signed.
- Only component `agent` is installable; any other component fails the update.
  Entries for other os/arch are ignored; exactly one must match this platform.
- Repository layout: `<repo>/agent/<version>/<os>-<arch>/agent[.exe]`.
- Versions are `MAJOR.MINOR.PATCH[-pre]`, no build metadata; `0.0.0-dev` is the
  unset build version and sorts below `0.0.0`.
- No expiry in the manifest: a replay can only install a version that is newer
  than the highest installed, so it repeats the signed intent.
- A version that was installed and rolled back (it did not start, did not report
  health or did not stay healthy) is recorded in `<state_dir>/rejected.json` and
  refused from then on; publish a higher version. An update stopped before the
  new agent ran, or by the updater being killed, is not recorded.
- The staged binary is hashed again after the lock wait, and what is copied into
  place must have the manifest's SHA-256.
- Health: record version == manifest version and `time` after the start call.
  The agent retries for 3 s to put a record in place, and keeps running if it
  cannot; the next write is 10 s later.
- Commit: after that first record the updater releases the agent lock and
  watches the new agent for the stable period (`stable_period_seconds` in
  `updater.json`, default 300). If the service stops, the agent restarts (another
  version or PID in the health record) or the newest record is over 45 s old,
  the previous agent is put back. The update is committed, and the backup
  deleted, only at the end of the period. An updater interrupted while watching
  starts the whole period again on `recover`.
- A rollback that has put the previous file back is finished even if that agent
  does not report health: the updater reports the failure and removes the
  journal, so that a later release can be applied. `updater apply` therefore returns
  after the stable period.
- The updater does not update itself (component `updater` is refused).
