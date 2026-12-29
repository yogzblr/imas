// Stream I end-to-end: the Kubernetes and helm actions through jobctl and the
// real agent. The cluster tests use the kind cluster of
// .github/workflows/v2-E.yml; the refusal test needs no cluster.
package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A kubeconfig that runs a program to get its credential fails closed.
func TestIKubeExecUserRefused(t *testing.T) {
	e := New(t, "-allow", "appdeploy,shell,kube-namespace")
	marker := e.Path("ran")
	kubeconfig := `apiVersion: v1
kind: Config
current-context: c
contexts: [{name: c, context: {cluster: c, user: u}}]
clusters: [{name: c, cluster: {server: "https://127.0.0.1:1"}}]
users:
  - name: u
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: touch
        args: ["` + filepath.ToSlash(marker) + `"]
        interactiveMode: Never
`
	bundle := bundleDir(t, e, "app", `name: Kube
jobs:
  - name: a
    steps:
      - name: ns
        uses: kube-namespace
        with:
          kubeconfig: "{{ params.token }}"
          name: x
          action: create
`)
	res, log := appdeployJob(t, e, bundle, "run", 60, map[string]string{"dest": e.Dir}, map[string]string{"token": kubeconfig})
	if res == nil || res.Status != "failed" || !strings.Contains(res.Body.Error, "runs a program") {
		t.Fatalf("%+v %s", res, log)
	}
	if exists(marker) {
		t.Fatal("the kubeconfig's program ran")
	}
}

func kubeconfigFile(t *testing.T) string {
	t.Helper()
	path := os.Getenv("IMAS_TEST_KUBECONFIG")
	if path == "" {
		t.Skip("IMAS_TEST_KUBECONFIG is not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// clientKey is a line of the kubeconfig that must not leak.
func clientKey(t *testing.T, kubeconfig string) string {
	t.Helper()
	for _, line := range strings.Split(kubeconfig, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "client-key-data: "); ok {
			return v[:64]
		}
	}
	t.Fatal("the kubeconfig has no client-key-data")
	return ""
}

// Checks 1 and 13: the example bundle of examples/E is planned and run.
func TestIKubeExampleBundle(t *testing.T) {
	kubeconfig := kubeconfigFile(t)
	e := New(t, "-allow", "appdeploy,kube-namespace,kube-apply,kube-rollout,kube-port-forward")
	bundle := e.Path("app")
	if err := os.CopyFS(bundle, os.DirFS("../examples/E")); err != nil {
		t.Fatal(err)
	}
	secrets := map[string]string{"kubeconfig": kubeconfig}
	params := map[string]string{"namespace": "imas-i-example"}

	res, log := appdeployJob(t, e, bundle, "plan", 120, params, secrets)
	if res == nil || res.Status != "succeeded" || !strings.Contains(string(res.Body.Output), "would be created") {
		t.Fatalf("plan: %+v %s", res, log)
	}
	res, log = appdeployJob(t, e, bundle, "run", 600, params, secrets)
	if res == nil || res.Status != "succeeded" {
		t.Fatalf("run: %+v %s", res, log)
	}
	noSecret(t, e, res, log, clientKey(t, kubeconfig))
}

// helm installs a chart from the bundle; then a rollout that never ends is cut
// off by the job's timeout and leaves nothing behind (check 3).
func TestIKubeHelmAndTimeout(t *testing.T) {
	kubeconfig := kubeconfigFile(t)
	e := New(t, "-allow", "appdeploy,helm,kube-apply,kube-rollout")
	bundle := bundleDir(t, e, "app", `name: Helm
jobs:
  - name: a
    steps:
      - name: install
        uses: helm
        with:
          kubeconfig: "{{ params.token }}"
          release: imas-i
          chart: chart
          namespace: imas-i-helm
          create_namespace: true
          wait: true
      - name: stuck
        uses: kube-apply
        with:
          kubeconfig: "{{ params.token }}"
          namespace: imas-i-helm
          manifests: [stuck.yaml]
      - name: wait
        uses: kube-rollout
        with:
          kubeconfig: "{{ params.token }}"
          namespace: imas-i-helm
          name: stuck
          action: status
          timeout: 10m
`)
	for name, content := range map[string]string{
		"chart/Chart.yaml":        "apiVersion: v2\nname: demo\nversion: 0.1.0\n",
		"chart/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: from-helm}\ndata: {a: b}\n",
		"stuck.yaml": `apiVersion: apps/v1
kind: Deployment
metadata: {name: stuck}
spec:
  replicas: 1
  selector: {matchLabels: {app: stuck}}
  template:
    metadata: {labels: {app: stuck}}
    spec:
      containers:
        - name: c
          image: registry.invalid/never:1
`,
	} {
		path := filepath.Join(bundle, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, log := appdeployJob(t, e, bundle, "run", 60, map[string]string{"dest": e.Dir}, map[string]string{"token": kubeconfig})
	if res == nil || res.Status != "timed_out" {
		t.Fatalf("%+v %s", res, log)
	}
	if out := string(res.Body.Output); !strings.Contains(out, `"install"`) {
		t.Errorf("the steps so far are not in the output: %s", out)
	}
	if d := jobDirs(t, e); len(d) != 0 {
		t.Fatalf("job directory left behind: %v", d)
	}
	noSecret(t, e, res, log, clientKey(t, kubeconfig))
}
