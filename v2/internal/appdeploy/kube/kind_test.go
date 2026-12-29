package kube

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestKind runs the actions against a real cluster. It needs
// IMAS_TEST_KUBECONFIG, the path of a kubeconfig for a throwaway cluster, which
// .github/workflows/v2-E.yml sets for a kind cluster. Without it the test is
// skipped, as the database tests are without a DSN.
func TestKind(t *testing.T) {
	kc := os.Getenv("IMAS_TEST_KUBECONFIG")
	if kc == "" {
		t.Skip("IMAS_TEST_KUBECONFIG is not set")
	}
	env, _ := testEnv(t)
	ns := fmt.Sprintf("imas-e-%d", time.Now().UnixNano()%1_000_000)
	step := func(name string, uses string, with map[string]any) string {
		t.Helper()
		with["kubeconfig"] = kc
		out, err := run(t, uses, env, with)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return out.Stdout
	}
	t.Cleanup(func() {
		_, _ = run(t, "kube-namespace", env, map[string]any{"kubeconfig": kc, "name": ns, "action": "delete"})
	})

	step("create namespace", "kube-namespace", map[string]any{"name": ns, "action": "create", "labels": map[string]any{"imas": "e"}})

	manifest := func(mode string, replicas int) string {
		return fmt.Sprintf(`apiVersion: v1
kind: ConfigMap
metadata: {name: app-config}
data: {mode: %s}
---
apiVersion: v1
kind: Secret
metadata: {name: db}
stringData: {password: kind-secret-value-1}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  replicas: %d
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: web
        image: nginx:1.27-alpine
        ports: [{containerPort: 80}]
        readinessProbe: {httpGet: {path: /, port: 80}, periodSeconds: 2}
`, mode, replicas)
	}
	writeFile(t, env.ManifestDir, "app.yaml", manifest("one", 1))
	apply := map[string]any{"manifests": []any{"app.yaml"}, "namespace": ns}

	t.Run("apply and plan", func(t *testing.T) {
		with := func() map[string]any {
			return map[string]any{"kubeconfig": kc, "manifests": apply["manifests"], "namespace": ns}
		}
		p, err := plan(t, "kube-apply", env, with())
		if err != nil || !strings.Contains(p, "Deployment/"+ns+"/web: would be created") {
			t.Fatalf("%q %v", p, err)
		}
		if strings.Contains(p, "kind-secret-value-1") {
			t.Fatal("secret in the plan")
		}
		step("apply", "kube-apply", with())
		p, err = plan(t, "kube-apply", env, with())
		if err != nil || !strings.Contains(p, "ConfigMap/"+ns+"/app-config: no change") {
			t.Fatalf("%q %v", p, err)
		}
		writeFile(t, env.ManifestDir, "app.yaml", manifest("two", 1))
		p, _ = plan(t, "kube-apply", env, with())
		if !strings.Contains(p, "-  mode: one") || !strings.Contains(p, "+  mode: two") {
			t.Fatalf("no diff:\n%s", p)
		}
		step("apply again", "kube-apply", with())
	})

	t.Run("rollout, exec, logs, port-forward", func(t *testing.T) {
		step("status", "kube-rollout", map[string]any{"name": "web", "namespace": ns, "action": "status", "timeout": "4m"})
		if out := step("exec", "kube-exec", map[string]any{"label_selector": "app=web", "namespace": ns, "command": "echo from-pod"}); strings.TrimSpace(out) != "from-pod" {
			t.Fatalf("%q", out)
		}
		_, err := run(t, "kube-exec", env, map[string]any{"kubeconfig": kc, "label_selector": "app=web", "namespace": ns, "command": "exit 3"})
		if err == nil || !strings.Contains(err.Error(), "3") {
			t.Fatalf("exit status lost: %v", err)
		}
		if out := step("stdin", "kube-exec", map[string]any{"label_selector": "app=web", "namespace": ns, "command": []any{"cat"}, "stdin": "piped"}); out != "piped" {
			t.Fatalf("%q", out)
		}
		step("logs", "kube-logs", map[string]any{"label_selector": "app=web", "namespace": ns, "tail_lines": 20, "fail_on_patterns": []any{"panic:"}})
		out := step("port-forward", "kube-port-forward", map[string]any{"label_selector": "app=web", "namespace": ns, "remote_port": 80, "http_check": "/", "duration": "30s"})
		if !strings.Contains(out, `"http_status":200`) {
			t.Fatal(out)
		}
	})

	t.Run("scale, restart, undo, pod restart", func(t *testing.T) {
		step("scale", "kube-scale", map[string]any{"name": "web", "namespace": ns, "replicas": 2})
		step("status", "kube-rollout", map[string]any{"name": "web", "namespace": ns, "action": "status", "timeout": "4m"})
		step("restart", "kube-rollout", map[string]any{"name": "web", "namespace": ns})
		step("status", "kube-rollout", map[string]any{"name": "web", "namespace": ns, "action": "status", "timeout": "4m"})
		step("undo", "kube-rollout", map[string]any{"name": "web", "namespace": ns, "action": "undo"})
		step("status", "kube-rollout", map[string]any{"name": "web", "namespace": ns, "action": "status", "timeout": "4m"})
		out := step("pod", "kube-resource", map[string]any{"kind": "pods", "action": "list", "namespace": ns})
		i := strings.Index(out, `"name":"web-`)
		if i < 0 {
			t.Fatal(out)
		}
		name := strings.SplitN(out[i+len(`"name":"`):], `"`, 2)[0]
		step("pod restart", "kube-pod-restart", map[string]any{"pod": name, "namespace": ns})
		step("status", "kube-rollout", map[string]any{"name": "web", "namespace": ns, "action": "status", "timeout": "4m"})
	})

	t.Run("resource", func(t *testing.T) {
		out := step("get secret", "kube-resource", map[string]any{"kind": "secrets", "action": "get", "name": "db", "namespace": ns})
		if !strings.Contains(out, "a2luZC1zZWNyZXQtdmFsdWUtMQ") { // base64 of the value
			t.Fatal(out)
		}
		step("create", "kube-resource", map[string]any{"kind": "configmaps", "action": "create", "name": "made", "namespace": ns,
			"spec": map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "data": map[string]any{"k": "v"}}})
		step("patch", "kube-resource", map[string]any{"kind": "configmaps", "action": "patch", "name": "made", "namespace": ns,
			"patch": map[string]any{"data": map[string]any{"k": "w"}}})
		step("delete", "kube-resource", map[string]any{"kind": "configmaps", "action": "delete", "name": "made", "namespace": ns})
	})

	t.Run("helm", func(t *testing.T) {
		writeChart(t, env.ManifestDir, "chart", "0.1.0", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-cm\ndata:\n  mode: {{ .Values.mode | quote }}\n")
		with := func(extra map[string]any) map[string]any {
			m := map[string]any{"release": "demo", "chart": "chart", "namespace": ns, "wait": true, "timeout": "2m"}
			for k, v := range extra {
				m[k] = v
			}
			m["kubeconfig"] = kc
			return m
		}
		p, err := plan(t, "helm", env, with(nil))
		if err != nil || !strings.Contains(p, "would be installed") {
			t.Fatalf("%q %v", p, err)
		}
		step("install", "helm", with(nil))
		p, err = plan(t, "helm", env, with(map[string]any{"values": map[string]any{"mode": "fast"}}))
		if err != nil || !strings.Contains(p, "+  mode: fast") {
			t.Fatalf("%q %v", p, err)
		}
		step("upgrade", "helm", with(map[string]any{"values": map[string]any{"mode": "fast"}}))
		if out := step("values", "helm", with(map[string]any{"action": "get-values"})); !strings.Contains(out, "fast") {
			t.Fatal(out)
		}
		step("delete", "helm", with(map[string]any{"action": "delete"}))
	})

	t.Run("node", func(t *testing.T) {
		out := step("list", "kube-node", map[string]any{"action": "list"})
		var l struct {
			Nodes []struct {
				Name   string
				Labels map[string]string
			}
		}
		mustJSON(t, out, &l)
		if len(l.Nodes) == 0 {
			t.Fatal(out)
		}
		node := l.Nodes[len(l.Nodes)-1].Name
		step("cordon", "kube-node", map[string]any{"action": "cordon", "name": node})
		step("uncordon", "kube-node", map[string]any{"action": "uncordon", "name": node})
		step("patch", "kube-node", map[string]any{"action": "patch", "name": node, "patch": map[string]any{"metadata": map[string]any{"labels": map[string]any{"imas-e": "1"}}}})
	})

	t.Run("unreachable plan", func(t *testing.T) {
		bad := "apiVersion: v1\nkind: Config\ncurrent-context: c\ncontexts:\n- name: c\n  context: {cluster: k, user: u}\nclusters:\n- name: k\n  cluster: {server: 'https://127.0.0.1:1'}\nusers:\n- name: u\n  user: {token: not-a-real-token-1}\n"
		p, err := plan(t, "kube-apply", env, map[string]any{"kubeconfig": bad, "manifests": []any{"app.yaml"}})
		if err != nil || !strings.Contains(p, "cluster not reachable") {
			t.Fatalf("%q %v", p, err)
		}
	})
}
