# Stream E: Kubernetes and helm actions

Code: `internal/appdeploy/kube`. Contract notes: `contract-E.md`. Example:
`examples/E/`.

## Run the tests

From `v2/`, in bash or PowerShell:

    go test ./internal/appdeploy/kube/

These use fake clusters and run on Linux and Windows. `TestKind` needs a real
cluster and is skipped without `IMAS_TEST_KUBECONFIG`:

    kind create cluster --name imas-e --config <(printf 'kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes:\n- role: control-plane\n- role: worker\n')
    kind get kubeconfig --name imas-e > /tmp/kubeconfig
    IMAS_TEST_KUBECONFIG=/tmp/kubeconfig go test -v -run 'TestKind$' ./internal/appdeploy/kube/

CI: `.github/workflows/v2-E.yml` (package tests on both systems, kind on Linux).

## Adding an action

Write an `act` (or `planned`, with a `plan`) in its own file and register it in
`init`. Take its arguments from a struct with json tags, so unknown fields are
refused; take a cluster only through `connect`, so tests can replace it.

## What stream I must prove

Jobs do not run on Windows until stream A has merged, so these end-to-end jobs
were not run. They are listed for the stream I pull request.

1. On Windows: an `appdeploy` job whose workflow uses `kube-apply`,
   `kube-resource`, `kube-scale`, `kube-rollout` and `helm` (local chart) runs
   through `agent run` against a cluster the Windows runner can reach. The
   runner has no Docker, so this needs a cluster reachable from it (a remote
   one with a kubeconfig secret). If none is available, report it as not run.
2. On Windows: plan mode (`mode: plan`) of a workflow with `kube-apply` and
   `helm` returns the diff text in the sealed result, with Secret values hidden.
3. On Windows: a kubeconfig that is a relative bundle path and one that is
   inline YAML, in a job, with the token absent from the log, the result and
   `agent.json`-adjacent state files (check 5).
4. On Linux and Windows: a job whose kubeconfig has an `exec` user fails closed
   and runs nothing (check 4 in spirit).
5. On Linux: the same workflow against `kind` through `jobctl job` and
   `agent run`, in place of the package-level `TestKind`; with the real `http`
   and `run_sql` as other steps (check 1 and 13).
6. A job cancelled or timed out during `kube-rollout status`,
   `kube-port-forward` and `helm` with `wait` leaves no process behind and no job
   directory (check 3); the actions stop on the context, which is tested here
   only with fakes.
7. `helm` with an `oci://` chart and with `repo_url`: fetching, against a
   registry and a repository.
8. The engine (stream C) calls `Check` for every step before the first runs,
   calls `Plan` only on `registry.Planner`, and passes a masker that already holds
   the job's secrets.
