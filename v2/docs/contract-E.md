# Stream E: contract notes

Choices made where `BUILD.md` says nothing or is ambiguous. Stream I merges
these into `CONTRACT.md`.

## Both actions with a plan

Only `kube-apply` and `helm` implement `registry.Planner`. The other actions
change something directly, so the engine lists them in a plan without a diff.

## kubeconfig

- A path (absolute, or relative to the bundle and not leaving it) or inline YAML
  (anything with a newline, or that starts `apiVersion:`). Inline content stays
  in memory, including for helm, which gets it through an in-memory REST client
  getter.
- **Refused:** a user with `exec` or `auth-provider` (they run a program, which
  the action list does not cover) and a cluster with
  `insecure-skip-tls-verify`. There is no way to turn either on.
- **Refused:** `tokenFile`, `client-certificate`, `client-key` and
  `certificate-authority`, in a kubeconfig of either form. Only inline data is
  used.
- **Refused:** a cluster whose `server` is not an `https://` URL.
- Tokens, passwords, client keys and inline content are added to the masker
  before anything can fail.

## Arguments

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

## helm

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

## Added by stream I

- `kube-apply` plan: a new object in a namespace that does not exist yet is
  shown as "would be created" from the manifest as written, with a note that the
  server has not checked it (a server dry run cannot go into a missing
  namespace).
