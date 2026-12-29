# Stream E: Kubernetes and helm actions

## Done

- All eleven actions of step 8c in `internal/appdeploy/kube`, replacing the
  stubs: `kube-apply`, `kube-exec`, `kube-logs`, `kube-scale`, `kube-rollout`,
  `kube-namespace`, `kube-resource`, `kube-node`, `kube-port-forward`,
  `kube-pod-restart`, `helm`.
- Plan diffs (step 8d): `kube-apply` (server-side dry run against the live
  object) and `helm` (rendered release against the stored release). Both hide
  Secret values and note an unreachable cluster instead of failing.
- Fake-cluster unit tests for every action, plus helm tests with a real chart,
  an in-memory release store and a printing kube client.
- `TestKind` (real cluster) and `.github/workflows/v2-E.yml`: package tests on
  `ubuntu-latest` (race) and `windows-latest`, and a kind job.
- Notes: `docs/E.md`, `docs/contract-E.md`; example: `examples/E/`.

## Next

- Stream I: the end-to-end jobs listed in `docs/E.md` ("What stream I must
  prove"), including the Windows ones, and `go mod tidy` (this package imports
  `k8s.io/api`, `k8s.io/cli-runtime` and `sigs.k8s.io/yaml`, which `go.mod`
  lists as indirect).

## Not verified

- `TestKind` and the Windows package tests ran only in CI (run 52440377808:
  ubuntu, windows and kind all passed); this session has no cluster or Windows.
- The licence check and the full `v2-agent.yml` suite: not run on this branch
  (that workflow triggers on pushes to `main` and `v2-agent`, and on the pull
  request). The package adds no module, only imports of pinned ones.
- `helm` with an `oci://` chart or a chart repository (`repo_url`): argument
  rules are tested; fetching is not, since it needs a registry.
- `kube-node drain` with pods on the node, `kube-exec` and `kube-port-forward`
  over the real transport: covered by `TestKind` only where it runs.
