# Example: kube-demo

A bundle for an `appdeploy` job that uses `kube-namespace`, `kube-apply`,
`kube-rollout` and `kube-port-forward`. The kubeconfig and any password are
parameters; give them as secrets, never in a committed file:

    jobctl inspect examples/E
    jobctl bundle examples/E

then a spec with `-secret kubeconfig=@kubeconfig.yaml` (see `jobctl examples`).
A kubeconfig with an `exec` user or `insecure-skip-tls-verify` is refused.
Use `mode: plan` to see the diff first.
