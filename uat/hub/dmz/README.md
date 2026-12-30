# UAT DMZ hub (UAT.3a)

Installs the published DMZ chart, `deploy/helm/nats` (farmerbus and the Envoy
gateway), on the `uat-dmz` cluster, waits until both are Ready, exposes them
on the DMZ address, and checks the gateway from the runner. It is one step of
the Azure UAT gate (`docs/claude-code-parallel-build-plan.md`, section 4h).

**Status: ran once on Azure, single node.** Azure UAT run 38107290465
(2026-10-11) installed and checked this hub, before the stateless build
(P21). The HA DMZ (`values-ha.yaml`, a 3-node bus and 3 Envoys) has not run
on a cluster yet: Run 3 of `uat/RUNBOOK.md` is its first run. What is
checked offline is under [Tests](#tests).

Nothing here is Azure specific. Every script takes a kubeconfig and an
endpoints file, so the local rig (UAT.8) runs the same scripts.

| File | What it is |
|---|---|
| `values-uat.yaml` | The static half of the chart values: one replica each, small requests, the bus settings the farmer chart expects, the certificate Secret names |
| `install.sh` | Pulls the chart for `release_tag`, writes the run's values and manifests, installs, waits, exposes |
| `check.sh` | The checks from the runner, with curl and openssl only |
| `lib.sh` | Shared by both: the endpoints file, the fixed names, the generated values and manifests |
| `dmz_test.go` | The offline tests (`go test ./uat/hub/dmz/`) |
| `testdata/` | Sample endpoints files |

## Endpoints file

JSON. The `dmz` and `core` objects have the shape of the tofu output `uat`
(section 4h, Shared contract), plus optional ports and the issuer name, so
the tofu `uat` JSON is itself a valid endpoints file. Extra keys are ignored.

```json
{
  "cluster_issuer": "imas-uat-ca",
  "dmz":  { "name": "uat-dmz", "private_ip": "10.60.1.4", "public_ip": "203.0.113.10",
            "fqdn": "uatabc123-dmz.centralindia.cloudapp.azure.com",
            "ports": { "envoy": 8443, "bus": 8442 } },
  "core": { "name": "uat-core", "private_ip": "10.60.2.4",
            "fqdn": "uatabc123-core.centralindia.cloudapp.azure.com",
            "ports": { "farmer_api": 5405 } }
}
```

| Key | Required | Default | Used for |
|---|---|---|---|
| `dmz.fqdn` | yes | | the public name: a SAN of the Envoy certificate, SNI and Host in `check.sh` from the runner |
| `dmz.private_ip` | yes | | the node address core dials for the bus; an IP SAN of the bus certificate |
| `dmz.public_ip` | no | `dmz.fqdn` | where `check.sh` connects (the FQDN is still sent and verified) |
| `dmz.ports.envoy` | no | 8443 | Envoy's node port (and load balancer port): sprouts and the runner connect here. Owner's decision, 2026-10-06 |
| `dmz.ports.bus` (or `dmz.ports.bus_client`) | no | 8442 | the bus client node port: core connects here. Owner's decision, 2026-10-06 |
| `dmz.envoy_service_type` | no | `NodePort` | `NodePort` or `LoadBalancer`, as UAT.2's PR #130 writes it; `install.sh --expose` overrides it |
| `core.private_ip` | yes | | core's first node: Envoy's farmer upstream and the NetworkPolicy peer for core when the fields below are absent |
| `core.fqdn` | yes | | checked as a DNS name (unused otherwise) |
| `core.ports.farmer_api` | no | 5405 | Envoy's farmer upstream port |
| `dmz.nodes` (or `dmz.node_names`), `dmz.node_private_ips` | no | one node at `dmz.private_ip` | every DMZ node (`uat/k0s` writes them from tofu, P24): more than one makes an HA DMZ (`values-ha.yaml`, [HA DMZ hub](#ha-dmz-hub)); the addresses are IP SANs of the bus certificate |
| `dmz.api_address` | no | `dmz.private_ip` | the DMZ's private address (its internal load balancer on an HA hub): an IP SAN of the bus certificate, `dmz.json`'s `bus.address` |
| `core.node_private_ips` | no | `[core.private_ip]` | every core node: core's traffic to the bus comes from them (the bus NetworkPolicy's sources) |
| `core.api_address` | no | `core.private_ip` | core's private address (its internal load balancer on an HA hub): Envoy's farmer upstream and its egress rule, and the accounts endpoint's default host |
| `dmz.account_store.endpoint` | no | `<core.api_address>:9000` | the accounts bucket's S3 endpoint the bus's loader sidecar reads (`host:port`, no scheme). The default is core's RustFS on its hostPort 9000 (`uat/hub/core` `core.accountsStorePort`), which core's NetworkPolicy and NSG (`uat/tofu` `accounts_store_port`) open to the DMZ nodes only. On an HA core hub (P24) the same address and port reach Versity Gateway through core's edge proxy, and `<core.private_ip>` is core's `api_address` (its internal load balancer) |
| `dmz.account_store.use_ssl` | no | `false` | TLS to that endpoint |
| `dmz.account_store.egress_cidr` | when the endpoint is a DNS name | for an IP endpoint, that IP as a `/32`; none for a DNS name (`install.sh` does not resolve it, so supply the CIDR) | the bus NetworkPolicy's one egress rule into core |
| `cluster_issuer` (or `ca.cluster_issuer`) | no | `imas-uat-ca` | the cert-manager ClusterIssuer of the UAT CA (UAT.2). `uat/hub/core` spells it `ca.cluster_issuer`; either is read, `cluster_issuer` first |
| `private_dns_zone` | no | `uat.imas.internal` | the run's private DNS zone (UAT.1's `private_dns_zone`). `dmz.<zone>` and `core.<zone>` are the hubs' private names; see [Private names](#private-names) |
| `dmz.private_fqdn`, `core.private_fqdn` | no | `dmz.<zone>`, `core.<zone>` | the hubs' private names spelled out, as `uat/hub/core` reads them; an explicit one wins over the zone |

The defaults are the ports in the nats and farmer chart READMEs. The shape is
this brief's proposal: the contract names the file but does not spell it
out. UAT.2's PR #130 writes nearly the same file (`uat/k0s`,
`endpoints.json`): it names the bus port `bus_client`, which is read too
(`testdata/endpoints-uat2.json`). If UAT.2, UAT.6 or UAT.8 settle on another
shape, only `dmz_load_endpoints` in `lib.sh` changes.

## install.sh

```sh
uat/hub/dmz/install.sh --kubeconfig dmz.kubeconfig --endpoints endpoints.json \
  --release-tag v0.1.0-rc.4 --seeds-from-kubeconfig core.kubeconfig \
  --accounts-reader-dir <core state-dir>/core/sensitive/s3/accounts-reader \
  --loader-seed <core state-dir>/core/sensitive/seeds/bus-loader-user.nk \
  [--fence-seed <core state-dir>/core/sensitive/seeds/bus-fence-user.nk] --workdir out/dmz
```

`--fence-seed` is read on an HA DMZ only (see [HA DMZ hub](#ha-dmz-hub)).

`--help` lists every option. In order, it:

1. **Pulls the chart of the release.** The chart version and the farmerbus
   image tag are both `release_tag` without its leading `v`; the tag must
   be `vX.Y.Z` or `vX.Y.Z-rc.N`, so `latest` can never get in. The chart
   comes from GitHub Container Registry as an OCI chart, which
   `publish-packages.yml` pushes (`docs/RELEASING.md`):

   ```
   oci://ghcr.io/yogzblr/charts/nats
   ```

   `--chart-registry OCI_BASE` changes the base (default
   `oci://ghcr.io/yogzblr/charts`; it replaces `--chart-repo-url`, which no
   longer exists). The script runs `helm pull <base>/nats --version
   <X.Y.Z[-rc.N]> --destination <workdir>/chart` with an empty registry
   config, so it is **anonymous**: no login and no token, and a login the
   runner happens to have is not used. The pulled `.tgz` is kept in the work
   directory. If the pull fails, the chart package may still be private: the
   owner makes each chart package public once, in its GHCR package settings,
   after the first push. Needs Helm 3.8 or later (or 4). The Buildkite
   `imashelm` registry is superseded for charts.
   **Pre-releases:** an exact `--version` selects `0.1.0-rc.4` like any
   other version. Helm leaves pre-releases out only when it resolves a
   range or "the newest" (that is what `--devel` is for), and this script
   never does either, so nothing but the named version can be pulled. The
   pulled chart's `version` and `appVersion` are both checked against the
   tag, and the farmerbus image tag is set explicitly as well. Envoy's
   image is the chart's `envoyproxy/envoy:v1.35.3`, not an imas image,
   pinned by digest in `values-uat.yaml` (`envoy.image.digest`).
2. **Writes the run's values and manifests** into the work directory:
   `values-run.yaml` (image tag, the loader's bus CA ConfigMap name,
   farmer upstream, NetworkPolicy egress to core), `values-accounts.yaml` (the accounts bucket endpoint and the bus
   egress to it), `manifests.yaml` (two Certificates, two Services, one
   NetworkPolicy), then renders the chart offline into `rendered.yaml` and
   refuses a render that runs another farmerbus image or any `:latest`.
3. **Checks the cluster** (UAT.2's part): reachable, cert-manager present,
   the ClusterIssuer Ready.
4. **Copies the public NATS trust** (P21 slice 1): ConfigMap
   `imas-nats-trust` in `imas-dmz`, the copy of the one core's OpenBao
   bootstrap Job writes in `imas-core` (owner decision c: the DMZ bus gets
   it by hand or pipeline; `deploy/helm/nats/README.md`, "NATS trust").
   The bus holds no trust chain seed: the operator, operator-signing, SYS
   account and tenant keys are Transit keys on core, and this single-node
   bus needs no fence user, so no trust chain or farmer seed enters the
   DMZ; the only seed there is the account loader's SYS user seed (below). The
   trust comes from core: either `--trust-dir` (a directory with
   `operator.jwt`, `operator.pub`, `operator-signing.pub`,
   `sys-account.pub`, `sys-account.jwt` and, if core minted them,
   `bus-fence-user.jwt` and `bus-loader-user.jwt`) or
   `--seeds-from-kubeconfig` (read from `imas-core/imas-nats-trust` on the
   core cluster; the option keeps its pre-P21 name because the UAT
   workflow and the local rig call it). Only those keys are copied, and
   only after they check out: every required key present, no NKey seed
   anywhere, the public keys of the right kind, the operator JWT
   self-signed by `operator.pub`, listing `operator-signing.pub` and
   naming `sys-account.pub`, and the SYS account JWT signed by
   `operator-signing.pub`. With neither option the ConfigMap must already
   exist here and pass the same checks.
   **The bus CA** (unit S1) is copied only when the bus runs in
   `bus.tls.mode=openbao`, which install.sh reads from its render (the
   loader's `loader-ca` volume is then a ConfigMap). The UAT runs `secret`
   mode, so a UAT run copies nothing here; the loader reads `ca.crt` of
   `imas-farmerbus-tls`. In `openbao` mode, `--seeds-from-kubeconfig`
   copies key `ca.crt` alone, public data only, from ConfigMap
   `DMZ_BUS_CA_SRC_CONFIGMAP` in core (core's
   `natsTrust.busCAConfigMapName`) to `DMZ_BUS_CA_CONFIGMAP` here, after
   checking it is one CA certificate with no private key; `values-run.yaml`
   sets the chart's `loader.caConfigMap` to that name. Both variables come
   from the environment and default to `imas-bus-ca`; a different
   destination is a rename. Without the option the ConfigMap must already
   exist here and pass the same check.
   Then **the bus loader's two Secrets** (P21 slice 2; the bus has no PVC):
   `imas-bus-accounts-reader` from `--accounts-reader-dir` (the read-only
   accounts credential `uat/hub/core/rustfs-setup.sh` leaves in
   `<core state-dir>/core/sensitive/s3/accounts-reader`) and
   `imas-bus-loader-sys-user` (key `user.nk`) from `--loader-seed` (the
   `nk -gen user` seed `uat/hub/core/seeds.sh` leaves in
   `<core state-dir>/core/sensitive/seeds/bus-loader-user.nk`; its public
   key is core's `natsTrust.busLoaderUserPub`, so the trust carries its
   `bus-loader-user.jwt`). Without an option the Secret must already
   exist.
5. **Applies the manifests** and waits for both certificates.
6. **Installs** release `imas-dmz` in namespace `imas-dmz` with
   `values-uat.yaml`, `values-run.yaml` then `values-accounts.yaml`, and
   waits for the StatefulSet
   and the Deployment to roll out, both pods to be Ready, and both exposure
   Services to have a ready endpoint.
7. With `--expose loadbalancer`, **waits for the load balancer's address**
   (up to `--timeout`) and fails if none comes.
8. **Writes `dmz.json`**, nothing secret, for the core side and enrolment:
   the sprouts' `wss://` URL, how Envoy is exposed (and the load balancer's
   address), and the bus addressing (see below).

`--render-only` stops after step 2 and touches no cluster (`--chart` then
takes a local chart; an install always pulls the published one).

### Private names

Owner's decision, 2026-10-06: "Private DNS names dmz./core.uat.imas.internal
go in the Shared contract, with SANs, farmerinterface and farmerbusurl using
them." UAT.1 (PR #135) creates them as an Azure Private DNS zone linked to
the VNet; the zone is `private_dns_zone` in the endpoints file (default
`uat.imas.internal`), so the local rig can use its own. Here:

| Name | Used for |
|---|---|
| `dmz.<zone>` (`dmz.uat.imas.internal`) | a SAN of the Envoy certificate (sprouts' `farmerinterface`; `envoy.sprout_bus_url` in `dmz.json`), and of the bus certificate (farmer's `farmerbusurl` is `tls://dmz.uat.imas.internal:8442`, `bus.farmerbusurl` in `dmz.json`) |
| `core.<zone>` (`core.uat.imas.internal`) | the SNI Envoy sends to farmer. Envoy still dials farmer by the core private IP, so the NetworkPolicy `ipBlock` and the upstream agree and Envoy needs no DNS for it |
| `dmz.fqdn` (public) | the second SAN of the Envoy certificate: the runner reaches Envoy from outside the VNet, where the private names do not resolve |

### Names

Fixed, so the core side can rely on them (`values-uat.yaml` sets
`fullnameOverride`): release and namespace `imas-dmz`, bus client Service
`imas-dmz-nats-bus`, Envoy Deployment `imas-dmz-nats-envoy`, certificates
`imas-envoy-dmz-tls` and `imas-farmerbus-tls`. These are the names
`deploy/helm/farmer`'s `TestContractWithNatsChart` uses.

### Exposure

The owner's decisions of 2026-10-06, verbatim:

- "The envoy should be behind an app gateway in production. For simplicity
  let's use 8443 as node port. It should support both load balancer and
  node port."
- "Envoy and bus Services are owned by UAT.3a install.sh via chart values
  with pinned node ports; UAT.2 expose.sh must not create them."
- "Option (b): bus node port 8442, DMZ node port range 8442-8443 only."

So `install.sh` creates both Services, with their node ports pinned, and
leaves the chart's own ClusterIP Services as they are:

| Service | Selects | `--expose nodeport` (default) | `--expose loadbalancer` |
|---|---|---|---|
| `imas-dmz-nats-envoy-edge` | the Envoy pod | NodePort, node port `dmz.ports.envoy` (8443), to the `https` container port (8443) | LoadBalancer on port 8443, to the same container port, node port pinned to 8443 too |
| `imas-dmz-nats-bus-core` | the bus pod | NodePort, node port `dmz.ports.bus` (8442), to the `client` container port (5406) | the same: only core dials the bus |

- The DMZ's NodePort range is 8442-8443 (UAT.2 sets it), so both node ports
  are pinned in both modes and nothing is left to allocation. 6443, 8080
  and the other ports k0s uses stay outside the range.
- **The Services are this script's own manifests, not chart values**
  (owner's decision, below): the nats chart has no value for a node port,
  and its bus Service carries the websocket port too.
- **LoadBalancer** needs a load balancer controller in the cluster (k0s ships
  none; in production an application gateway sits in front instead).
  `install.sh` waits up to `--timeout` for the Service's address, writes it
  to `dmz.json` (`envoy.load_balancer_address`), and fails, naming
  `--expose nodeport`, if none comes. `check.sh --connect <address>` then
  probes it. The DMZ FQDN must resolve to that address for sprouts.
- Without `--expose`, the endpoints file's `dmz.envoy_service_type` picks the
  mode, else NodePort.
- Both Services use `externalTrafficPolicy: Local`, so traffic is not
  source-NATed: the bus rule below sees core's own address, and Envoy sees
  the client's.

Section 4h restricts who reaches these ports with the NSGs (UAT.1): core to
8442, sprouts and the runner to 8443. Inside the cluster, the chart's Envoy
policy already admits anyone on the listener port, and
`imas-dmz-nats-bus-uat-core` adds each core node's address
(`core.node_private_ips`, else `core.private_ip`) as a `/32` to the bus's
client pod port, 5406, and on an HA DMZ the Azure health probe's source
(168.63.129.16/32), so every node with a bus pod stays in the internal load
balancer's rule (policies are additive; it opens nothing else).

## HA DMZ hub

When the endpoints file lists several DMZ nodes (`dmz.nodes`; the
workflow's `hub_nodes` 3; brief H4, P24), `install.sh`:

- passes `values-ha.yaml` after `values-uat.yaml`: the bus a three-node NATS
  cluster (`bus.replicaCount` 3, the fence user's seed from Secret
  `imas-bus-fence-user`, the route password from Secret
  `imas-bus-route-auth`) and Envoy 3 replicas, each spread one per node
  (maxSkew 1, `DoNotSchedule`) with a PodDisruptionBudget. The bus keeps no
  volume: its resolver directory is the chart's `emptyDir`, rebuilt by the
  loader from the accounts bucket at every start;
- issues the bus certificate for every bus pod's headless name (routes are
  mutual TLS and verify them) and every DMZ address;
- refuses to install a trust without `bus-fence-user.jwt` (core mints it
  from `natsTrust.busFenceUserPub`, which `uat/hub/core` sets for an HA DMZ),
  makes `imas-bus-fence-user` from `--fence-seed` (or keeps the existing
  Secret), and generates the route password once (64 hex characters,
  `openssl rand`; it never leaves the DMZ cluster);
- points Envoy's farmer upstream, its egress rule and the loader's accounts
  endpoint at core's private address (`core.api_address`, core's internal
  load balancer on an HA core hub), and admits core's traffic from every
  core node and the probe.

`check.sh`'s enrolment burst defaults to 41 per Envoy (one per DMZ node),
since a load balancer spreads the requests over Envoys that each keep their
own bucket.

## check.sh

```sh
uat/hub/dmz/check.sh --endpoints endpoints.json --ca-file uat-ca.pem [--kubeconfig dmz.kubeconfig]
```

Only curl and openssl touch the network (plus jq for the endpoints file and
coreutils). OpenSSL 3 and Linux are required: D9 and D11 time with
`/proc/uptime`, so a step of the wall clock cannot change a verdict. Every probe connects to `dmz.public_ip`
(or the FQDN, or `--connect ADDRESS`, for instance a load balancer's) and
sends the FQDN as SNI and Host; curl never uses a proxy,
because the probe must come from the runner's own connection, the one the
DMZ NSG is set for (`uat/tofu` `public_ingress`; the hardened mode admits
only its ranges). The UAT CA is the only
trust anchor: the system store is switched off for openssl (`-no-CAfile
-no-CApath -no-CAstore`) and for curl (an empty `--capath`).

The expected answers are the ones `deploy/envoy/envoy.yaml`'s header
documents and the chart's rendering of it keeps
(`deploy/helm/nats/README.md`, "Envoy and `jwt_authn`"), checked against
what the repo's real-Envoy tests assert (`internal/pki/envoy_e2e_test.go`,
`internal/api/envoy_e2e_test.go`: "want 401 from jwt_authn"):

| Id | Request | Pass when |
|---|---|---|
| D1 | `openssl s_client` to the listener | the chain verifies against the UAT CA alone and the certificate names the DMZ FQDN (`Verify return code: 0 (ok)`) |
| D2 | the same with the system store only | it does not verify (the listener serves the UAT certificate, not a public one) |
| D3 | `GET /files/uat-dmz-check`, no token | 401 with jwt_authn's body (`Jwt is missing`) |
| D4 | the same with a forged token | 401 with jwt_authn's body. The token is a well-formed EdDSA JWT with `iss: imas-gateway`, signed by a key made on the spot, so only the signature is wrong |
| D5 | `GET /` with a websocket upgrade, no token | 401 with jwt_authn's body |
| D6 | the same with the forged token | 401 with jwt_authn's body |
| D7 | `GET /v1/sprout/update-manifest`, no token | 401 with jwt_authn's body (route 2b) |
| D8 | `POST /v1/enroll` with `{}` | farmer's own `401 {"error":"enrollment_failed"}` (`internal/api/handlers/enroll.go`): no JWT gate, and Envoy reaches farmer. 502, 503 or 504 is reported as farmer unreachable |
| D9 | `--max-burst` (41 per Envoy, one Envoy per DMZ node) `POST /v1/enroll` at once, 24 in flight, each on a new connection so the load balancer spreads them | Envoy answers `429 local_rate_limited`. Each Envoy's bucket holds 20 and gets 20 per 60 s (one token every 3 s with Envoy's timer-less bucket, the default since 1.31; or 20 at once on a timer), so inside any window shorter than 60 s one Envoy serves at most 40, and 40 × Envoys + 1 must draw a 429. The burst's duration is in the message; a burst over 30 s with no 429 is reported as too slow to test the limit, not as a missing limit (W13: sent one after the other at 0.6 s each, 121 took 74 s and three Envoys earned about 134 tokens) |
| D10 | `POST /v1/refresh` with `{}`, while `/v1/enroll`'s bucket is empty | farmer's `401 enrollment_failed`, not 429: no JWT gate, and a bucket of its own |
| D11 | `--refill-wait` (75) s after D9's burst ended, two `POST /v1/enroll` per Envoy at once | every one reaches farmer: after a whole fill interval every Envoy's bucket is full again, not only the one a probe happens to reach, and enrolment goes through any of them |
| D12 | `openssl s_client` again, sending and verifying `dmz.<zone>` over the same connection | the certificate also verifies for the private name sprouts use (the runner cannot resolve it, so only the name changes) |
| D13 | `kubectl get pods` of the bus (needs `--kubeconfig`) | design T5: the `farmerbus` container has no `IMAS_NATS_*_SEED` or `*_SEED_FILE` variable except the clustered fence user's |
| D14 | the same pods | no OpenBao signing settings (`IMAS_NATSSIGN_*`, `IMAS_NATSBOOT_*`), and every pod's `farmerbus` container mounts ConfigMap `imas-nats-trust` at exactly the directory `IMAS_NATS_TRUST_DIR` names |
| D15 | `kubectl get configmap imas-nats-trust` and the pods' Ready condition | the trust passes install.sh's checks (complete, public, the chain hangs together) and every bus pod is Ready: the bus started from the published operator JWT alone |
| D16 | per Running Envoy pod, `kubectl port-forward` to its admin port (9901, bound to 127.0.0.1 in the pod), `GET /config_dump` and `/stats?filter=rate_limit` | one pod per DMZ node, and each one's config has the `local_ratelimit` HTTP filter and `/v1/enroll`'s bucket (stat prefix `enroll_rate_limiter`, 20 max, 20 per fill, 60 s, enabled and enforced 100%). The filter, the route and the stats (enabled, enforced, ok, rate_limited) go into `--diagnostics DIR/envoy/<pod>/`, pass or fail; the rest of the dump is not kept. The stats are not asserted: the spread does not promise each Envoy a 429 |

"jwt_authn's body" means a 401 whose body starts with `Jwt ` or `Jwks `
(Envoy's reasons: `Jwt is missing`, `Jwt verification fails`, `Jwks doesn't
have key to match kid or alg from Jwt`), so a 401 from farmer cannot pass for
one from Envoy.

D1 to D7 need only the DMZ hub. D8 to D11 need farmer up on
core. D13 to D16 read the cluster and are skipped without `--kubeconfig`. **Run it before enrolment:** D9 empties the Envoys' `/v1/enroll` buckets, and
enrolling through a drained Envoy is refused with 429 until it refills; D11 waits
for that (skip it with `--refill-wait 0` only if nothing enrols for the next
minute). Each check prints `PASS`, `FAIL` or `SKIP` with its id; the exit
code is 1 if any failed. With `--kubeconfig`, a failure also prints the
pods, Services and endpoint slices of `imas-dmz`.

## What is assumed about the core side

UAT.3b builds the core hub in parallel; these are the assumptions this side
makes, and what `dmz.json` gives it.

1. **The trust is core's.** Core's OpenBao bootstrap Job writes
   `imas-nats-trust` in `imas-core` from its Transit keys. This side copies
   its public keys and generates nothing. **Owner's decision, 2026-10-06:
   "Install order is core first, then DMZ."** So by the time this runs, the
   core hub and its trust ConfigMap exist, `--seeds-from-kubeconfig
   core.kubeconfig` is the way to pass it, and D8, D10 and D11 of
   `check.sh` can reach farmer.
   (Section 4h of the plan still says "DMZ install, core install"; amending
   it is outside this brief.)
2. **farmer's API is reachable at `core.private_ip:core.ports.farmer_api`**
   from the DMZ node, over HTTPS, and serves `/v1/enroll`, `/v1/refresh`,
   `/files/`, `/v1/sprout/update-manifest` and the JWKS at
   `/v1/.well-known/jwks.json` there. How core exposes it (NodePort, host
   port) is UAT.3b's choice, as long as the endpoints file
   names the port. farmer's NetworkPolicy admits the DMZ: its
   `networkPolicy.dmz.*` selects pods, which a peer in another cluster is
   not, so core needs an `ipBlock` for `dmz.private_ip/32` on the farmer API
   port (traffic from Envoy is source-NATed to the DMZ node's address).
3. **farmer and saasapi reach the bus at `tls://dmz.uat.imas.internal:8442`**
   (owner's decision: `farmerbusurl` uses the private name; `dmz.json`,
   `bus.farmerbusurl`). The name resolves to `dmz.private_ip` inside the
   VNet, and from core's pods if their DNS forwards to the node's resolver.
   farmer and saasapi verify that name; the bus certificate carries it, and
   the DMZ private IP. UAT.3b installs the farmer chart with `bus.host` set to
   this name (read from the same endpoints file: `dmz.private_fqdn`, else
   `dmz.<private_dns_zone>`), and with `bus.egressCIDRs` set to
   `dmz.private_ip/32`, which opens core's egress on 8442.
4. **Core's connections arrive from `core.private_ip`.** Pod egress leaving
   the core node is source-NATed to the node's address (true of k0s's
   default kube-router and of kind); the bus rule admits that address only.
5. **One UAT CA on both hubs.** UAT.2 sets up the same per-run root as a
   ClusterIssuer on each hub, so the bus certificate's `ca.crt` is the CA
   farmer's and saasapi's bus CA settings (`bus.ca`, `tls`) must trust.
6. **farmer hands sprouts `wss://dmz.uat.imas.internal:8443/`** as
   `bus.sproutBusURLs` (`dmz.json`, `envoy.sprout_bus_url`), and the
   enrolment (UAT.4) points sprouts' `farmerinterface` and `farmerapiport`
   at the same host and port (owner's decision on the private names), with the UAT CA as `sproutrootca` and
   `sproutrootcatofu: false`.
7. **Same `organization`** on both charts (`imas`, the farmer chart's
   default), and farmer's `gatewayjwtttl` at its 24 h default, which the
   `/v1/refresh` bucket here is sized for (a six-sprout fleet: 1 per second,
   300 burst).
8. **farmer's API certificate is not checked by Envoy.** Upstream TLS
   verification is off, as in the reference `envoy.yaml`, because the
   farmer certificate comes from core's own PKI. Envoy sends
   `core.uat.imas.internal` as SNI so that turning verification on later
   needs only that name in
   farmer's certificate and its CA in `envoy.upstreamTLS`.

## Tests

`go test ./uat/hub/dmz/` (part of `go test ./...`; each test skips when a
tool it needs is missing, and with `IMAS_REQUIRE_HELM=1`, as in CI, a missing
helm, bash or jq fails the render tests instead):

- **Render** (`TestRender*`): packages `deploy/helm/nats` the way
  `publish-packages.yml` does (version and appVersion `0.1.0-rc.4`), runs
  `install.sh --render-only` for four endpoints files (a full one, a bare
  tofu `uat` JSON, UAT.2's shape, and one with NodePort-range ports) and for
  `--expose loadbalancer`, runs `helm lint` with the same values, and checks the render:
  the Envoy Deployment mounts `imas-envoy-dmz-tls`, which the Certificate
  for exactly the DMZ FQDN from the UAT ClusterIssuer writes; the listener
  is 8443 with that certificate; the `farmer_api` and `recipe_service`
  clusters are the core private IP and farmer API port; the JWKS URL;
  `nats_websocket` is the bus Service on 5407; the bus settings the farmer
  chart expects; replicas of one and the small requests; the farmerbus
  image is the release's and nothing is `:latest`; the NetworkPolicy
  egress to the core IP; the exposure Services select the right pods and
  target ports that exist, Envoy as NodePort 8443 (or a LoadBalancer on
  8443, node port pinned to 8443) and the bus as NodePort 8442; and
  `dmz.json`. `TestRenderServiceTypeFromEndpoints`: the endpoints file's
  `dmz.envoy_service_type` picks the mode unless `--expose` is given.
- **The install path with stub kubectl and helm** (`TestInstallWithStubs`):
  the order of the steps; no registry credential passed to helm, even
  with a token in the environment; an exact-version `helm pull` and no
  `--devel`; only the trust ConfigMap's public keys read from core and put
  in the DMZ ConfigMap unchanged, and no farmer or trust chain seed Secret
  read or made (only the loader's); every
  DMZ call carrying the DMZ kubeconfig. `TestInstallRefusesBadTrust`: an
  incomplete trust, a seed in it, or a chain that does not hang together is
  refused from each source, before anything reaches the cluster.
  `TestCheckBusFromTrustOnly`: D13 to D15 pass on a bus started from the
  trust alone and fail on a seed, a Transit setting, a missing trust
  volume, a pod not Ready or a bad trust. `TestInstallLoadBalancerWithStubs`: the load
  balancer's address lands in `dmz.json`, and no address fails the
  install.
- **Refusals** (`TestInstallRefuses`, `TestCheckRefuses`): bad tags
  (`latest`, no `v`, `-beta`), a chart whose version or appVersion differs
  from the tag, bad endpoints, conflicting options.
- **check.sh against a fake Envoy** (`TestCheck*`), with the real curl and
  openssl: a TLS server with a test CA that answers as `envoy.yaml`
  documents passes D1 to D12; fakes that leave `/files/` open, accept a
  forged token, do not rate limit, cannot reach farmer, share the
  `/v1/refresh` bucket, present another CA's certificate, a certificate for
  another name, or one without the private name each fail the right checks.
- **Lint** (`TestLint`): `shellcheck -x` on the scripts and `yamllint -s` on
  `values-uat.yaml`, `values-ha.yaml` and the generated values and manifests
  (an HA render among them).
- **HA DMZ** (`dmz_ha_test.go`, with `uat/k0s`'s HA endpoints):
  `TestRenderHA` (bus and Envoy 3 replicas spread one per node with PDBs, no
  volume claim and the resolver on an `emptyDir`, the fence and route
  Secrets, every bus pod and DMZ address on the bus certificate with client
  auth, the bus ingress from the three core nodes and the probe, Envoy and
  the loader on core's internal load balancer, `dmz.json`);
  `TestRenderSingleNodeHasNoHAPieces`; `TestInstallHAWithStubs` (a trust
  without the fence user's JWT refused before the chart, the fence and route
  Secrets made, the route password 64 hex characters, `values-ha.yaml` in
  the upgrade, existing Secrets kept); `TestCheckEnrollBurstFollowsEnvoys`
  (three fake Envoys behind a round-robin balancer: the default burst drains
  them, 41 does not).

Also run by hand for this brief: `kubeconform -strict` (Kubernetes 1.30
schemas, cert-manager from the CRDs catalog) on the rendered chart and the
generated manifests, valid. **Not run:** anything against a cluster, the
Buildkite registry, GHCR or a real Envoy; `envoy --mode validate` on the
render (no Envoy binary here); the API server accepting node ports 8442
and 8443, which depends on UAT.2's range.

## Owner's decisions (2026-10-06), answering earlier open questions

- **Exposure:** Envoy on node port 8443, NodePort or LoadBalancer; the Envoy
  and bus Services are this script's, with pinned node ports, and UAT.2's
  `expose.sh` must not create them. The bus is on node port 8442 and the DMZ
  NodePort range is 8442-8443 only (option (b) of UAT.2's PR #130). This
  answers the earlier questions about 8443 falling outside UAT.2's range and
  about two Services wanting one node port.
- **Install order:** core first, then DMZ (assumption 1 above).
- **Private names:** `dmz.uat.imas.internal` and `core.uat.imas.internal`,
  used for the SANs, `farmerinterface` and `farmerbusurl` (see
  [Private names](#private-names)). This answers where sprouts and core find
  the DMZ.
- **Chart registry:** GHCR (OCI), pulled anonymously; no token. The Buildkite `imashelm` token path was removed earlier, and the registry is superseded for charts (UAT.10).
- **Services through chart values:** "Accept install.sh's own manifests for
  now. The bus Service carries both 5406 and 5407, and the 8442–8443 range
  can't host a node port for 5407. A deploy/helm/nats change can be a
  follow-up task later". So `install.sh` keeps creating both Services.
  The nats chart has since gained the values for it (`bus.coreService`, a
  client-port-only bus Service, and `envoy.service.nodePort`); the UAT
  keeps `install.sh`'s Services as the owner decided, and the chart's own
  Services stay ClusterIP in `values-uat.yaml`.

## Open questions

1. **Bus port toward core.** The Shared contract says "core reaches only the
   bus websocket port on the DMZ". farmer and saasapi dial the bus's TCP
   client port, `tls://...:5406` (farmer chart, "Reaching the bus"); only
   Envoy uses the websocket port 5407, inside the DMZ cluster. Core reaches
   the client port on node port 8442 (owner's decision), so the NSG rule is
   core to 8442 (PR #135 is being updated by its owner).
2. **The endpoints file's shape** is this brief's proposal (above); UAT.2's
   PR #130 writes nearly the same file and both are read here. UAT.3b and
   UAT.8 should read and write the same one.
3. **Section 4h still lists "DMZ install, core install"**; the owner's
   install-order decision needs it amended, outside this brief.
4. **LoadBalancer in UAT.** No load balancer controller is installed on the
   k0s hubs, so `--expose loadbalancer` would wait and fail there; it is
   ready for a cluster that has one.
5. **`farmerbusurl` on the private name, in the farmer chart.** Settled by
   UAT.9: `uat/hub/core` installs the chart with `bus.host` set to the
   DMZ's private name, so `farmerbusurl` and saasapi's `SAASAPI_NATS_URL` are
   `tls://dmz.uat.imas.internal:8442`; this side makes sure the bus
   certificate carries the name. Not run on a cluster.
6. **Private names from pods.** Envoy dials farmer by IP, so the DMZ needs no
   private name resolution. Core's pods need `dmz.uat.imas.internal` to
   resolve: CoreDNS forwards to the node's resolver by default on k0s, and
   the zone is linked to the VNet, but this has not been tried.
7. **The Shared contract** (section 4h) is to carry the private names; that
   text is outside this brief.
