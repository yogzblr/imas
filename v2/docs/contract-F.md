# Contract notes: stream F (collector configuration)

Choices made where `BUILD.md` says nothing or where a collector's real behaviour
forced one. Each is the narrower option. Stream I merges these into
`CONTRACT.md`.

## Wire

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
- `agent_stats` carries `uptime_s` only; the rest is left out until stream A
  can supply it.

## Verification and what is remembered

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

## State and health reported

- `state` is `applying` during an apply, `applied` when every collector
  applied, `failed` when any did not or when a set was refused, `stale` when the
  last manifest had expired. A collector's `state` uses the same words.
- `last_good_hash` of a collector is the set hash at which that collector last
  applied (or was found unchanged). A collector that was left alone because its
  files did not change still moves to the new set hash.
- `health` is measured at every poll by running the collector's health step.
  `stopped` is for a program that cannot be started and a connection that is
  refused; `unhealthy` is anything else that fails.

## Applying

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

## Collector commands (checked against Fluent Bit v5.2.2, Alloy v1.23.0, OpenTelemetry Collector v0.167.0)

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

## jobctl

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
