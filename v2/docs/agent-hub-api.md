# Agent-to-hub API

Stream C of `BUILD-2.md`, wave 2. Status: **draft for approval. Nothing here is decided except what is marked fixed.** Review round 1 added proposed items P37 to P44 (the list is now 44 items; the earlier numbers did not change).

How to read this:

- **fixed** means the plan already says it: `BUILD-2.md` (wave 2 "Fixed" list and the streams E, J, U, F, D), or `BUILD.md` and `CONTRACT.md` for what the agent already implements (sync, `job.v1`, `job-result.v1`, `update.v1`). Where a fixed item comes from existing code, the code is named (section 10).
- **proposed** means this document made it up to fill a gap. Each proposed item has a tag `[P1]`, `[P2]`, ... and all tags are listed once, at the end ("Everything marked proposed"). **The user approves that list before anything is built against it.** No stream may treat a proposed item as decided.
- Where a row says fixed but one detail of it is proposed, the row says which.
- The schemas are in `v2/schemas/hub/`. The test hub is `jobctl serve-hub` (last section). Nothing in the agent was written or changed.

## 1. Hosts, identity, conventions

| Item | Status |
|---|---|
| Two hosts: `agent.<site>` (mTLS with the agent certificate) and `enrol.<site>` (server TLS only, CA pinned at install) | **fixed** |
| On mTLS routes the identity comes only from the certificate URI SAN `spiffe://<td>/t/<tenant>/g/<group>/e/<agent_id>`; nothing in a body or header is an identity | **fixed** |
| A body member `agent_id` (where a route has one) must equal the certificate's, else 400 `identity_mismatch` | **proposed** [P1] |
| Every per-agent table on the hub is keyed `(tenant, agent_id)`, never `agent_id` alone (`CLAUDE.md`) | **fixed** |
| Bodies are UTF-8 JSON, `Content-Type: application/json`. Byte strings are standard base64 with padding (as Go encodes `[]byte`, which `job.v1` already does). Times in bodies are RFC 3339 UTC with `Z`. Counts, sizes and versions are JSON integers | **proposed** [P2] |
| Error body on any 4xx or 5xx from the routes below: `{"error":{"code","message"}}`, `code` from the list in `schemas/hub/error.json`. The `code` is for programs. The `message` is a fixed text per code and never repeats anything the client sent (no schema error text, no reason such as "wrong audience"); the reason is kept in the hub's own log. The list of codes is part of the proposal | **proposed** [P3] |
| Retry rules for the agent: network error, 408, 425, 429 and 5xx are retried with back-off; a `Retry-After` in seconds is honoured and capped at 15 minutes; other 4xx are not retried and are reported. 401 and 403 on an mTLS route never cause a faster retry | **proposed** [P4] |
| Request size caps: health 16,384 bytes; `job.v1` and `job-result.v1` 5,000,000 bytes; sync request 1 MiB; all other requests 64 KiB | health and records **fixed**; the others **proposed** [P5] |
| Sync response at most 32 MiB (the limit the agent already applies) | **fixed** (implemented in `internal/configsync`) |
| The mTLS layer may be terminated by a gateway in front of the hub; how the hub learns the SAN from it is the hub's business and not part of this contract | **proposed** [P6] |

## 2. Routes

`Host` is `agent` (mTLS) or `enrol` (server TLS). `Status` is that of the route (method and path) and, in the notes, of details.

| Host | Route | Purpose | Status |
|---|---|---|---|
| enrol | `POST /v1/enrol/nonce` | get a server nonce for a cloud-verified binding | **proposed** [P7] |
| enrol | `POST /v1/enrol` | send an enrolment request | path and method **proposed** [P8]; its content is **fixed** in kind, field names **proposed** |
| enrol | `GET /v1/enrol/{request_id}` | poll for the result | **fixed** |
| enrol | `POST /v1/renew-expired` | renew a certificate that has expired, up to 30 days after | the 30 days **fixed**; route and method **proposed** [P9] |
| agent | `POST /v1/renew` | renew before expiry | route and method **proposed** [P9] |
| agent | `POST /v1/decommission` | decommission this agent | **fixed** |
| agent | `GET /v1/jobs/pending` | list pending jobs of both lanes | **fixed** |
| agent | `GET /v1/jobs/{job_id}/{attempt}` | fetch a `job.v1` (`attempt` may be `latest`) | path **proposed** [P10] |
| agent | `POST /v1/jobs/{job_id}/{attempt}/lease` | renew the lease on a job | **proposed** [P11] |
| agent | `POST /v1/jobs/{job_id}/{attempt}/result` | post a `job-result.v1` | **proposed** [P12] |
| agent | `GET /v1/agent/desired-version` | the update to install, or 204 | **fixed** |
| agent | `POST /v1/agent/sync` | collector configuration, key sets | **fixed** |
| agent | `POST /v1/agent/health` | hourly health message | **fixed** |
| agent | Centrifuge connection and channels | job notification, config hint | see section 4 |

The job id and the attempt in a path are the signed values of the `job.v1` record. The hub returns 404 (not 403) for a job that belongs to another agent or tenant, so an id cannot be probed. **proposed** [P37]

After decommission, every mTLS route except `POST /v1/decommission` answers 403 `decommissioned`. **proposed** [P38]

## 3. Enrolment, renewal, decommission

### 3.1 Enrolment (`enrol.<site>`)

What the request carries is **fixed**: an enrolment JWT, a machine fingerprint (hashed parts: machine id, hardware UUID, cloud instance id where present), a CSR, and an X25519 key with a proof signed by the CSR key.

`POST /v1/enrol`, body `schemas/hub/enrol-request.json`:

| Field | Status |
|---|---|
| `enrolment_jwt` (the token) | **fixed** (name **proposed** [P13]) |
| `fingerprint` (an object, see below) | **fixed** in content; the object and its member names `machine_id`, `hardware_uuid`, `cloud_instance_id` **proposed** [P14] |
| `csr_pem` (PEM PKCS#10) | **fixed** in content; name **proposed** [P13] |
| `x25519` = `{key_id, public, proof}` | **fixed** in content; members **proposed** [P13] |
| `request_id`, chosen by the agent: 16 to 48 bytes from a CSPRNG, base64url without padding (22 to 64 characters). At least 128 bits. The hub refuses one that does not decode to at least 16 bytes or has fewer than 12 distinct characters (a plainly patterned value). The poll route has no other authentication, so the id is what protects the result (it holds a certificate, not a key) | **proposed** [P15], entropy rule **proposed** [P43] |
| `agent_version`, `os` | **proposed** [P16] |
| `binding` = `{nonce, provider, document, signature}`, only for the verified level | level itself **fixed**; the object **proposed** [P7] |

Response `202 {"request_id"}` (`enrol-accepted.json`). **proposed** [P8]. Repeating the same body under the same `request_id` gives 202 again; another body under the same `request_id` gives 409. The agent repeats the request after 10 minutes (**fixed**).

Enrolment JWT: a compact JWS, `alg` `EdDSA`. Claims (`enrol-jwt-claims.json`): `iss`, `aud` (the enrol host name), `jti`, `iat`, `exp`, `tenant`, `group`, optional `agent_id` (else the hub assigns one), optional `max_uses` (default 1). The hub checks signature, `aud`, `exp` and use count, and accepts an `iat` up to 60 s in the future (clock skew) **proposed** [P39]. **proposed** [P17]. Who mints tokens and where the verifying key lives is outside this document. The agent does not read a token's claims.

Fingerprint part values: lower-case hex of SHA-256 over `imas-fp-v1\n<member name>\n<raw value>`. **proposed** [P14]. Hashing is fixed; this exact preimage is not.

CSR and keys: the CSR key is **Ed25519**. The hub uses only the CSR's public key and ignores its subject and any names in it; it puts the URI SAN itself. The job result is signed "with the certificate key" (**fixed**), which is why Ed25519 is proposed: `job-result.v1` is signed with Ed25519 today. **proposed** [P18]. The X25519 proof is an Ed25519 signature by the CSR key over the ASCII `imas-x25519-proof-v1`, the 32-byte X25519 public key, and SHA-256 of the CSR's DER. **proposed** [P19].

Verified binding at AWS, Azure and GCP (**fixed**: a signed instance identity document with a server nonce): `POST /v1/enrol/nonce` returns `{"nonce","expires_at"}`; a nonce lives 10 minutes and works once **proposed** [P40]. The agent puts the nonce in the `binding` object with `provider`, the provider's document and signature. The issued result carries `binding_level` `reported` or `verified`. **proposed** [P7]. The test hub can also write `verified-fake` (section 8); that word is in the schema for the test hub only and is not a level of the contract. Note for approval: the AWS instance identity document has no field for a nonce, so for AWS the hub can check the signature and the document's age, but cannot bind the nonce to it; Azure attested data and a GCP identity token (audience) can carry it. See question Q3.

Poll: `GET /v1/enrol/{request_id}`:

| Item | Status |
|---|---|
| 404 while unknown (here: until the hub has a result for it) | **fixed**; that 404 also covers "received, not yet decided" **proposed** [P15] |
| 200 with a member `result` of `issued`, `refused` (with a `reason`) or `decommissioned` | **fixed** |
| First poll after 2 s, backing off to 10 s; repeat the request after 10 minutes | **fixed** |
| `issued` carries `agent_id`, `tenant`, `group`, `certificate_pem`, `ca_chain_pem`, `not_after`, `x25519_key_id`, `binding_level` | **proposed** [P20] |
| `refused` may carry `code` | **proposed** [P20] |

Certificate lifetime 7 days, renewal at two thirds of the lifetime, signed with the current key; an expired certificate may renew for 30 days on `enrol.<site>`; the previous encryption key is kept until the next renewal: all **fixed**.

### 3.2 Renewal

`POST /v1/renew` (agent host, mTLS with the current certificate) and `POST /v1/renew-expired` (enrol host; the body carries the expired certificate). Body `renew-request.json`: `csr_pem`, `x25519` (a new key with proof, so the encryption key rolls with the certificate), `ts`, `signature`, and `certificate_pem` on `renew-expired` only. Response 200 in the form of `issued` above. **proposed** [P9].

The signature (**fixed**: "signed with the current key") is Ed25519 by the current certificate key over SHA-256 of the UTF-8 text `<label>\n<tenant>\n<agent_id>\n<ts>\n<hex SHA-256 of the CSR DER>`, with `label` `renew` or `renew-expired`. The tenant is in the preimage, so a signature cannot be moved to another tenant that uses the same agent id (ids are unique per tenant only) **proposed** [P41]. The text starts with a label, never with `{`, so it can not be mistaken for a canonical JSON record such as a job result. `ts` is Unix seconds and must be within 5 minutes of the hub's clock. **proposed** [P21]. The hub checks that the body certificate chains to its CA (ignoring expiry) and expired at most 30 days ago (**fixed**), is not decommissioned, and that the CSR's new key proves the X25519 key. The CSR may carry a new key or the old one. **proposed** [P21]. The hub seals new jobs to the newest X25519 key; the agent keeps the previous private key until the next renewal (**fixed**).

### 3.3 Decommission

`POST /v1/decommission` on the agent host. **fixed**: the route, `ts`, and a signature over SHA-256 of `decommission`, agent id and `ts`. Body `decommission-request.json`: `agent_id` (**proposed** [P1]), `ts`, `signature`. The text hashed is `decommission\n<tenant>\n<agent_id>\n<ts>`; the plan names "`decommission`, agent id and `ts`" and the tenant is **added** to it, for the reason given under renewal **proposed** [P41] (this changes the wording of a fixed item, so it needs a yes of its own); `ts` is Unix seconds, within 5 minutes of the hub's clock; the signature is Ed25519 by the certificate key, base64. **proposed** [P22]. Response 204; repeating it is 204 too (**proposed** [P22]). After it, every mTLS route answers 403 `decommissioned` and the enrolment poll answers `decommissioned`.

## 4. Jobs and channels

### 4.1 Records

`job.v1` and `job-result.v1`: **fixed**, as implemented in `internal/envelope` and described in `BUILD.md` and `CONTRACT.md`; the schemas `job.v1.json` and `job-result.v1.json` describe their members as they are today. At most 5,000,000 bytes (**fixed**). The result is signed with the certificate key (**fixed**); see [P18]. Dedupe is on job id plus attempt (**fixed**). The control lane accepts only `cancel` and `place-key` (**fixed**); the executor lane takes `action` and `appdeploy`.

`type` `place-key` (payload schema `place-key.json`): `collectors`, `group_jwt`, `key_id`, optional `not_after`. What it is for is **fixed** (write a rotated group JWT for the collectors without losing buffered data); its members are **proposed** [P23]. The payload is sealed like any other, so the JWT is never in clear on the wire or in a log.

### 4.2 Pickup

| Item | Status |
|---|---|
| Pickup by notification on a per-agent Centrifuge channel carrying the job id only | **fixed** |
| `GET /v1/jobs/pending` every 60 s when the channel is down, returning both lanes | **fixed** |
| Channel name `job:<tenant>:<agent_id>`; message `{"job_id"}` (`job-notification.json`) | **proposed** [P24] |
| Pending response `{"executor":[{job_id,attempt}],"control":[{job_id,attempt}]}` (`jobs-pending.json`), both arrays always present, each sorted by job id and attempt | **proposed** [P25] |
| Pending lists every job of the agent that has no final result and has not expired, including one that is leased, so an agent that restarted finds it again | **proposed** [P25] |
| Fetch: 200 with the `job.v1` record, 404 unknown, 410 expired. `attempt` may be `latest` (for a notification, which carries no attempt) | **proposed** [P10] |

### 4.3 Lease and result

- Lease: `POST /v1/jobs/{job_id}/{attempt}/lease`, empty body, 200 `{"lease_expires_at"}` (`lease-response.json`). The lease is 120 s; the agent renews it every 40 s while the job runs. **proposed** [P11]. What a lease does and does not do:
  - A lapsed lease alone does nothing. The job stays listed as pending, and the holder's result is still accepted. The hub cannot sign a new attempt; only the backend can.
  - When the backend has queued a **later attempt** of the same job: the earlier attempt is no longer listed as pending; a lease call for it gets 409 `lease_lost`; and a result for it is accepted only while its lease has not lapsed, else 409 `lease_lost`. The later attempt is unaffected.
  - A lease call or a result after a final result gets 409 (`lease_lost` and `result_conflict` respectively).
  The test hub enforces exactly this.
- Result: `POST /v1/jobs/{job_id}/{attempt}/result`, body a `job-result.v1`. 204 when stored. The same final record again: 204. A different final record, or a `started` record, after a final one: 409 `result_conflict`. 400 if the signature or the identity fields do not verify. 413 when the body is larger than 5,000,000 bytes (the fixed record cap; a body of exactly 5,000,000 bytes is read). A `started` result before the final one is accepted and is not final. **proposed** [P12]. The agent retries until it gets 204 and keeps the record across restarts (stream J).

### 4.4 Centrifuge

The client library is Centrifuge's (MIT, stream J). Connection authentication is **proposed** [P26]: the connection is to the agent host with the same mTLS certificate; the gateway maps the SAN to the Centrifuge user and the agent sends no token. The hub allows subscription only to the channels below and only for the agent's own tenant and agent id. If the gateway cannot do this, the alternative is a short-lived connection token from a route on the agent host; this is question Q4.

| Channel | Message | Status |
|---|---|---|
| per agent: `job:<tenant>:<agent_id>` | `{"job_id"}` | the channel and "job id only" **fixed**; name and member **proposed** [P24] |
| `cfg:<tenant>:<group>` | `{"hash","spread_s"}` (`config-hint.json`) | **fixed** |

Config hint: wait a random 0 to `spread_s` s (default 30, cap 600), then sync. The 60 s poll stays. **fixed**.

## 5. Updates

`GET /v1/agent/desired-version`: 204 or 200 with `update-manifest.v1`; poll every 5 to 15 minutes with jitter. **fixed**.

What `update-manifest.v1` is, is **proposed** [P27]: the `update.v1` record that `internal/updater` reads today (`version`, `tenant`, `group`, `sealed`; the manifest sealed to the updater's key and signed with a release key), with `components` allowed to name `updater` as well as `agent` (stream U must update both). Optional query members `agent_version`, `updater_version`, `os`, `arch`, for the hub's information only; the hub decides by ring, tenant and group and the record carries its own checks. The manifest carries no artifact URL (**fixed**, requirements item 20).

## 6. Sync, key sets, continuity

`POST /v1/agent/sync` as in `BUILD.md` and `internal/configsync` (**fixed**): request members `agent_id`, `agent_version`, `os`, `clock`, `agent_stats`, `collectors`, `hash`, `state`, `collector_status` (and `reason`, which `CONTRACT.md` records); 204 when `hash` is current; otherwise 200 with `hash`, `server_time`, `manifests`, `files`; any other status means back off. It also carries `key_set_versions` and returns `key_sets` when newer (**fixed**).

| Item | Status |
|---|---|
| `key_set_versions`: an object from key set name (`config`, `release`, `job`) to the version held, an integer; a name left out or 0 means none held | names **fixed**; shape **proposed** [P28] |
| `key_sets` in the response: an object from name to key set, only for sets newer than the version held | name **fixed**; shape **proposed** [P28] |
| A key set has `version`, `keys`, `signed_by`, `signature` by one offline key pinned at install | **fixed** |
| `keys` is a list of `{key_id, public, not_after?}` (`public` base64, Ed25519); `signed_by` is the id of the offline key | **proposed** [P29] |
| The signature covers canonical JSON (RFC 8785) of `{name, version, keys, signed_by}`, Ed25519 | **proposed** [P29] |
| The agent accepts a set only if the signature verifies against the pinned offline key and the version is higher than the one held; during a rollover `keys` lists the old and the new key | verification and pinned key **fixed**; the rest **proposed** [P29] |
| If `hash` is current but a key set is newer: 200 with `hash`, `server_time` and `key_sets`, and **no** `manifests` or `files` (absent, not empty: absent means "configuration unchanged") | **proposed** [P30] |
| `fingerprint` in every sync request: the object of section 3.1 | "fingerprint parts on every sync" **fixed**; name and shape **proposed** [P14] |
| `continuity` in every sync request: `{"n","value"}` | "a rolling continuity value" **fixed**; everything else **proposed** [P31] |
| Mismatches: 409 `fingerprint_mismatch`, 409 `continuity_mismatch` | **proposed** [P32] |
| Recovery from a mismatch (a genuine hardware change, a restored backup): the hub keeps answering 409 until an operator approves the new fingerprint or the agent is decommissioned and enrolled again with a new token. The agent does nothing on its own to get out of it. This is a proposal only; see question Q7 | **proposed** [P44] |
| `key_set_versions`, `fingerprint` and `continuity` are optional in the schema until stream E, so the agent that exists today still validates | **proposed** [P33] |

Continuity (proposed [P31]): `value_0` = hex SHA-256 of `imas-continuity-v1\n<request_id>\n<machine_id part>`; `value_n` = hex SHA-256 of `imas-continuity-v1\n<value_(n-1)>\n<machine_id part>`. The agent sends its current `n` and `value`, and moves to the next after a sync that got a response. The hub accepts the stored pair, or the next one (a lost response), and otherwise answers 409. A disk copied to a second machine diverges from the original after the first sync of either.

## 7. Health

`POST /v1/agent/health`, hourly, body at most 16,384 bytes, 204 on success. **fixed**. The message is signed over canonical JSON (RFC 8785), integers only, at most 16 disks, `facts_hash` (**fixed**, stream F).

Members (`health-request.json`) are **proposed** [P34]: `type` (`health.v1`, so that a signed health message can never be taken for another record signed with the same key, such as a job result: a result has no such `type`), `version` (1), `agent_id`, `ts` (Unix seconds), `facts_hash`, `facts`, `host` (`uptime_s`, `cpu_permille`, `mem_used_bytes`, `load1_milli`), `core` (`rss_bytes`, `cpu_permille`, `handles`), `disks` (`mount`, `total_bytes`, `used_bytes`), `signature`. The facts are the fifteen of stream F: `os`, `arch`, `platform`, `platform_family`, `platform_version`, `kernel_version`, `hostname`, `virtualization_system`, `virtualization_role`, `cpu_model`, `cpu_logical`, `cpu_physical`, `mem_total_bytes`, `cloud`, `gpu` (**fixed** as the list).

- `facts` is sent in every health message and `facts_hash` is hex SHA-256 of the canonical JSON of `facts`. **proposed** [P35]. The plan names `facts_hash` but no other way for the facts to reach the hub; this one adds a member to a message with a 16,384-byte cap. See question Q5.
- `signature`: Ed25519 by the certificate key over the canonical JSON of the message without `signature`, base64. **proposed** [P36].
- `type` is required and must be `health.v1`, and `ts` must be larger than the `ts` of the last health message the hub accepted from that agent, else 409 `stale_message`. So an old message can neither overwrite a newer one nor be replayed. **proposed** [P42]

## 8. Test hub

`jobctl serve-hub` implements every route above on three loopback listeners, with free ports by default (`-agent-addr`, `-enrol-addr`, `-admin-addr`, port 0). It prints the three addresses as JSON and writes them to `-ready-file`. It needs a backend file from `jobctl init` (this stream adds `enrol_seed` and `offline_seed` to it).

```
jobctl init -dir d
jobctl hub-keys -backend d/backend.json                 # offline public key to pin at install
jobctl enrol-token -backend d/backend.json -tenant acme -group web [-agent id] [-ttl 1h] [-max-uses 1]
jobctl serve-hub -backend d/backend.json [-set set.json] [-update update.json] [-job job.json]... [-fault spec]...
```

Other flags: `-cert-ttl` (7 days), `-grace` (30 days), `-lease` (120 s), `-enrol auto|manual`, `-aud` (must match the token), `-accept-binding`, `-log`, `-unsafe-listen`.

The admin API has no authentication and can queue jobs and move the clock, so `-admin-addr` must be a loopback IP address; any other address (a name, `0.0.0.0`, a LAN address) is refused at start unless `-unsafe-listen` is given, which is **unsafe** and only for a machine nobody else can reach. The admin API also answers 403 to a request whose `Host` header is not `localhost` or a loopback IP, which is what a browser sends after DNS rebinding. Both are tested.

The agent listener verifies client certificates against the test CA using the hub's clock; the enrol listener is server TLS only. Certificates issued on enrolment and renewal have the URI SAN `spiffe://<trust-domain>/t/<tenant>/g/<group>/e/<agent_id>` and are signed by the test CA.

### Faults

`-fault 'ROUTE=KIND[:ARG...][,times=N]'`, or `POST /admin/faults` with `{"route","kind","status","retry_after_s","delay_ms","times"}`. `ROUTE` is a route as written in section 2 (for example `GET /v1/jobs/pending`, `POST /v1/jobs/{job_id}/{attempt}/result`) or `*`. `times` 0 means until `DELETE /admin/faults`.

| Kind | Effect |
|---|---|
| `status:CODE[:RETRY_AFTER_S]` | answer 4xx or 5xx before handling, with `Retry-After` if given |
| `delay:MS` | wait, then handle normally |
| `drop` | close the connection before handling |
| `drop-after` | handle the request, then close the connection without answering (a lost response; the state change happened) |
| `garbage` | handle, answer 200 with a body that is not JSON |
| `truncate` | handle, send half the body with the full length declared, and close |
| `oversize` | handle, and put 40 MiB of whitespace before the body |
| `tamper` | handle, then change the first byte of the first `signature` value in the response (job, key set, file, manifest) |

### Admin API (test only, plain HTTP on loopback, no authentication, not part of the contract)

`POST /admin/jobs[?notify=false]` (a `job.v1` record), `POST /admin/publish` (`{"channel","data"}`), `POST /admin/keysets` (`{"name","version","keys":[{"key_id","public"}]}`), `POST /admin/enrol/{request_id}` (`{"result","reason"}`, with `-enrol manual`), `POST /admin/clock` (`{"advance_s"}`, moves the hub's clock, which expires certificates), `GET /admin/results`, `GET /admin/publications`, `GET /admin/log`, `GET /admin/agents/{tenant}/{agent_id}`.

### What the test hub fakes or does not do

- **Centrifuge is not implemented.** Notifications and config hints are recorded and listed at `/admin/publications`; nothing can subscribe to them. Stream J needs either the Centrifuge server library added to the hub (MIT, but about 17 more modules, which is a `go.mod` change that was not made here) or a real Centrifugo in its CI. Question Q4.
- Verified binding: the hub checks the nonce only. `-accept-binding` makes it report `verified-fake`, a level that does not exist in the contract and cannot be mistaken for `verified`; without the flag it reports `reported`. No cloud document is verified.
- The agent certificates that `jobctl init` writes are ECDSA. For those, the hub checks result, health and decommission signatures against the agent's separate Ed25519 signing key from the backend file instead of the certificate key. Certificates the hub issues are Ed25519 and are checked as proposed. This transition exists only in the hub.
- An agent that was not enrolled through the hub (the one in the backend file) has its fingerprint and continuity accepted on first sight.
- State is in memory. The repository that serves the update binary is not part of the hub.
- The hub does not check a job's signature or that a job is well-formed beyond its schema (it is the backend's record, and the agent does the verifying).
- Not tested against a real agent: no agent code uses these routes yet.

## 9a. Where the fixed items taken from existing code come from

Checked against the code of this branch.

| Fixed item | Source |
|---|---|
| Sync response at most 32 MiB | `internal/configsync/wire.go:25` (`MaxResponseBytes`), enforced in `internal/configsync/run.go:323-327` |
| Sync request members `agent_id`, `agent_version`, `os`, `clock`, `agent_stats`, `collectors`, `hash`, `state`, `collector_status`, and `reason` | `internal/configsync/wire.go:59` (`Request`); `reason` is the extension recorded in `CONTRACT.md` |
| Sync response members `hash`, `server_time`, `manifests`, `files` | `internal/configsync/wire.go:107` (`Response`) |
| Executor lane types `action` and `appdeploy`; control lane type `cancel` with a target; a target only on `cancel` | `internal/envelope/types.go` (`CheckLane`) |
| Records at most 5,000,000 bytes | `internal/envelope/envelope.go:22` (`MaxRecord`), checked at lines 155, 167, 256, 266 |
| `job.v1` and `job-result.v1` members | `internal/envelope/envelope.go` (`Job`, `Result`) |
| `update.v1` members | `internal/updater/manifest.go` (`Update`) |

Two things the check found. First, the plan's control lane also has `place-key`, but `CheckLane` refuses any control type other than `cancel` today; `place-key` is fixed by the plan and not yet implemented (stream J). The `job.v1` schema lists it. Second, the updater reads only the component `agent` (`ComponentAgent` in `internal/updater/manifest.go`); stream U must add `updater` [P27].

## 9. Questions for the user

- Q1. Section 3.1: is `request_id` chosen by the agent (proposed), or returned by the hub? The plan says 404 while unknown, which reads as if the agent knows the id before the hub does.
- Q2. Section 3.1: must the agent certificate key be Ed25519 [P18]? The alternative is to keep a separate signing key for results, as today, and not change `job-result.v1` signing.
- Q3. AWS cannot bind a server nonce into its instance identity document. Accept freshness by the document's timestamp for AWS?
- Q4. How does the hub offer Centrifuge, and how is the client authenticated [P26]? This decides what the test hub needs in stream J.
- Q5. Should the facts travel in the health message [P35], or does the hub learn them some other way (a separate route)?
- Q6. Should 429 and `Retry-After` apply to enrolment too, so that a token cannot be used to flood the hub [P4]?
- Q7. Should a fingerprint mismatch ever clear by itself, or only through an operator or a new enrolment [P32, P44]?

These are the items the reviewer and the plan leave to you, and they stay proposed whatever the test hub does: P10, P12 (paths and semantics of fetch and result), P15 (agent-chosen `request_id`), P18 (Ed25519 certificate key), P24 (channel name), P26 (Centrifuge authentication), P30 (key-set-only response), P32 and P44 (fingerprint mismatch and its recovery).

## Everything marked proposed

This is the list to approve. Each entry is one tag used above.

- [P1] A body `agent_id` must equal the certificate's, else 400 `identity_mismatch`; `decommission-request` carries `agent_id`.
- [P2] JSON conventions: base64 bytes, RFC 3339 times, integer counts.
- [P3] The error body `{"error":{"code","message"}}`, its code list, and the rule that the message is fixed per code and never repeats client input.
- [P4] Retry rules: which statuses are retried, `Retry-After` honoured and capped at 15 minutes.
- [P5] Request size caps other than health and the job records: sync request 1 MiB, all others 64 KiB.
- [P6] Gateway termination of mTLS is outside the contract.
- [P7] `POST /v1/enrol/nonce`, the `binding` object, and `binding_level` in the result (`reported` or `verified`).
- [P8] `POST /v1/enrol` (path, method) and its 202 response `{"request_id"}`, with idempotent repeats and 409 for another body.
- [P9] `POST /v1/renew` and `POST /v1/renew-expired`: routes, the body and the response.
- [P10] `GET /v1/jobs/{job_id}/{attempt}`: path, `latest`, 404 and 410.
- [P11] `POST /v1/jobs/{job_id}/{attempt}/lease`: route, 120 s lease, 40 s renewal, and what a lease does (a lapsed lease alone does nothing; with a later attempt queued, the earlier attempt is unlisted, its lease call and its late result get 409 `lease_lost`).
- [P12] `POST /v1/jobs/{job_id}/{attempt}/result`: route, 204, same record 204, different record or a `started` after a final one 409, `started` before it not final, 413 above 5,000,000 bytes.
- [P13] Field names `enrolment_jwt`, `csr_pem`, `x25519` and its members `key_id`, `public`, `proof`.
- [P14] The fingerprint object, its member names `machine_id`, `hardware_uuid`, `cloud_instance_id`, the hashing preimage, and its use as `fingerprint` in sync.
- [P15] `request_id` chosen by the agent, its format, and 404 also meaning "not yet decided".
- [P16] `agent_version` and `os` in the enrolment request.
- [P17] The enrolment JWT: EdDSA compact JWS, its claims and the hub's checks.
- [P18] The certificate and CSR key is Ed25519, the hub ignores the CSR's names, and the result is signed with that key.
- [P19] The X25519 proof preimage and signature.
- [P20] The members of the `issued` and `refused` results (`agent_id`, `tenant`, `group`, `certificate_pem`, `ca_chain_pem`, `not_after`, `x25519_key_id`, `binding_level`, `code`).
- [P21] The renewal signature preimage, labels, `ts` in Unix seconds within 5 minutes, and the CSR may carry a new or the old key.
- [P22] The decommission preimage text, `ts` unit and skew, Ed25519 by the certificate key, 204 and idempotence.
- [P23] The `place-key` payload members (`collectors`, `group_jwt`, `key_id`, `not_after`).
- [P24] The per-agent channel name `job:<tenant>:<agent_id>` and the message member `job_id`.
- [P25] The pending response shape and that it includes leased jobs.
- [P26] Centrifuge connection authentication by the mTLS identity through the gateway, with no token.
- [P27] `update-manifest.v1` is the existing `update.v1` record, may name the `updater` component, and the optional query members.
- [P28] The shape of `key_set_versions` and of `key_sets`.
- [P29] The key set's `keys` entries, the signed content, and the acceptance rules beyond pinned-key verification.
- [P30] A 200 with `key_sets` and without `manifests` and `files` when only key sets changed.
- [P31] The `continuity` member and its definition.
- [P32] The 409 codes `fingerprint_mismatch` and `continuity_mismatch`.
- [P33] `key_set_versions`, `fingerprint` and `continuity` optional in the schema until stream E.
- [P34] The members of the health message.
- [P35] Facts carried in every health message and `facts_hash` defined as SHA-256 of their canonical JSON.
- [P36] The health signature: Ed25519 by the certificate key over the canonical JSON without `signature`.
- [P37] The hub answers 404, not 403, for a job that belongs to another agent or tenant.
- [P38] After decommission every mTLS route except decommission answers 403 `decommissioned`.
- [P39] The enrolment JWT `iat` may be up to 60 s in the future.
- [P40] A nonce lives 10 minutes and works once.
- [P41] The tenant is in the renewal and decommission signature preimages (this changes the wording of the fixed decommission item).
- [P42] Health messages carry `type` `health.v1`, and the hub refuses a `ts` not newer than the last accepted one (409 `stale_message`).
- [P43] The `request_id` entropy rule: at least 128 bits, refused if shorter or patterned.
- [P44] Recovery from a fingerprint mismatch: an operator approval or a new enrolment; never by itself.
