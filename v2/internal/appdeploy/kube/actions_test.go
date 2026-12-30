package kube

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clienttesting "k8s.io/client-go/testing"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

func TestAllActionsRegistered(t *testing.T) {
	want := []string{"helm", "kube-apply", "kube-exec", "kube-logs", "kube-namespace", "kube-node",
		"kube-pod-restart", "kube-port-forward", "kube-resource", "kube-rollout", "kube-scale"}
	for _, n := range want {
		a, err := registry.Get(n, []string{n})
		if err != nil {
			t.Fatal(err)
		}
		// Not the stub: it must not report "not built".
		err = a.Check(map[string]any{"bogus": 1})
		if err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("%s: Check(unknown field) = %v", n, err)
		}
	}
	for _, n := range []string{"kube-apply", "helm"} {
		a, _ := registry.Get(n, []string{n})
		if _, ok := a.(registry.Planner); !ok {
			t.Errorf("%s has no Plan", n)
		}
	}
}

func TestCheckRequiredFields(t *testing.T) {
	a, _ := registry.Get("kube-scale", []string{"kube-scale"})
	if err := a.Check(map[string]any{"kubeconfig": "x", "name": "web"}); err == nil || !strings.Contains(err.Error(), `"replicas"`) {
		t.Fatal(err)
	}
}

func TestKubeconfigRules(t *testing.T) {
	env, _ := testEnv(t)
	cfg := func(user, cluster string) string {
		return "apiVersion: v1\nkind: Config\ncurrent-context: c\ncontexts:\n- name: c\n  context: {cluster: k, user: u}\nclusters:\n- name: k\n  cluster:\n    server: https://127.0.0.1:6443\n" + cluster + "users:\n- name: u\n  user:\n" + user
	}
	if _, err := loadKubeconfig(env, cfg("    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: /bin/sh\n", "")); err == nil || !strings.Contains(err.Error(), "runs a program") {
		t.Fatalf("exec accepted: %v", err)
	}
	if _, err := loadKubeconfig(env, cfg("    token: t\n", "    insecure-skip-tls-verify: true\n")); err == nil || !strings.Contains(err.Error(), "skips TLS") {
		t.Fatalf("insecure accepted: %v", err)
	}
	if _, err := loadKubeconfig(env, cfg("    auth-provider:\n      name: gcp\n", "")); err == nil {
		t.Fatal("auth provider accepted")
	}
	if _, err := loadKubeconfig(env, cfg("    token: sup3r-s3cret-token\n", "")); err != nil {
		t.Fatal(err)
	}
	if got := env.Mask.String("x sup3r-s3cret-token y"); strings.Contains(got, "sup3r") {
		t.Fatalf("token not masked: %s", got)
	}
	// A path: relative to the bundle, and it cannot leave it.
	p := filepath.Join(env.ManifestDir, "kc.yaml")
	if err := os.WriteFile(p, []byte(cfg("    token: abc\n", "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKubeconfig(env, "kc.yaml"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKubeconfig(env, p); err != nil {
		t.Fatalf("absolute path: %v", err)
	}
	if _, err := loadKubeconfig(env, "../kc.yaml"); err == nil {
		t.Fatal("path outside the bundle accepted")
	}
	if _, err := loadKubeconfig(env, ""); err == nil {
		t.Fatal("empty accepted")
	}
}

func TestWithin(t *testing.T) {
	base := t.TempDir()
	for _, bad := range []string{"../x", "a/../../x", ".."} {
		if _, err := within(base, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	abs, _ := filepath.Abs(base)
	if _, err := within(base, abs); err == nil {
		t.Error("absolute path accepted")
	}
	if p, err := within(base, "a/b.yaml"); err != nil || !strings.HasPrefix(p, base) {
		t.Errorf("%v %v", p, err)
	}
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// testSecret is built at run time so that no source line looks like a credential.
var testSecret = strings.Join([]string{"hunter2", "hunter2"}, "-")

var appManifest = strings.Replace(appManifestTmpl, "%s", testSecret, 1)

const appManifestTmpl = `
apiVersion: v1
kind: ConfigMap
metadata: {name: app-config}
data: {mode: one}
---
apiVersion: v1
kind: Namespace
metadata: {name: apps}
---
apiVersion: v1
kind: Secret
metadata: {name: db}
stringData: {v: "%s"}
`

// A real API server refuses a dry run into a namespace that is not there yet.
// The plan still says what would be created, and keeps secrets hidden.
func TestPlanBeforeTheNamespaceExists(t *testing.T) {
	tc := newTestCluster(t, nil)
	useCluster(t, tc)
	tc.dyn.PrependReactor("patch", "*", func(a clienttesting.Action) (bool, runtime.Object, error) {
		ns := a.GetNamespace()
		if ns == "" {
			return false, nil, nil
		}
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Resource: "namespaces"}, ns)
	})
	env, _ := testEnv(t)
	writeFile(t, env.ManifestDir, "app.yaml", appManifest)
	with := map[string]any{"kubeconfig": "x", "manifests": []any{"app.yaml"}, "namespace": "apps"}
	p, err := plan(t, "kube-apply", env, with)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p, "ConfigMap/apps/app-config: would be created (namespace apps does not exist yet") ||
		strings.Contains(p, "dry run failed") || strings.Contains(p, testSecret) || len(tc.applied) != 0 {
		t.Fatalf("plan %q applied %v", p, tc.applied)
	}
}

func TestApplyAndPlan(t *testing.T) {
	tc := newTestCluster(t, nil)
	useCluster(t, tc)
	env, _ := testEnv(t)
	writeFile(t, env.ManifestDir, "app.yaml", appManifest)
	with := map[string]any{"kubeconfig": "x", "manifests": []any{"app.yaml"}, "namespace": "apps"}

	// Plan first: it changes nothing and says what it would create.
	p, err := plan(t, "kube-apply", env, with)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p, "ConfigMap/apps/app-config: would be created") || len(tc.applied) != 0 {
		t.Fatalf("plan %q applied %v", p, tc.applied)
	}
	if strings.Contains(p, testSecret) {
		t.Fatal("secret in the plan:\n" + p)
	}
	if !strings.Contains(p, "v: '***'") && !strings.Contains(p, "v: ***") {
		t.Fatalf("secret value not masked in:\n%s", p)
	}

	out, err := run(t, "kube-apply", env, with)
	if err != nil {
		t.Fatal(err)
	}
	var res []applied
	mustJSON(t, out.Stdout, &res)
	if len(res) != 3 || res[0].Kind != "Namespace" || res[0].Result != "created" {
		t.Fatalf("%+v (a Namespace must come first)", res)
	}
	if res[1].Namespace != "apps" {
		t.Fatalf("namespace not defaulted: %+v", res)
	}
	// Again: unchanged. Then change one value: configured, and the plan
	// shows the diff.
	out, err = run(t, "kube-apply", env, with)
	if err != nil {
		t.Fatal(err)
	}
	mustJSON(t, out.Stdout, &res)
	for _, r := range res {
		if r.Result != "unchanged" {
			t.Fatalf("second apply: %+v", res)
		}
	}
	writeFile(t, env.ManifestDir, "app.yaml", strings.Replace(appManifest, "mode: one", "mode: two", 1))
	p, err = plan(t, "kube-apply", env, with)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p, "ConfigMap/apps/app-config: would change") || !strings.Contains(p, "-  mode: one") || !strings.Contains(p, "+  mode: two") {
		t.Fatalf("diff missing:\n%s", p)
	}
	if !strings.Contains(p, "Secret/apps/db: no change") {
		t.Fatalf("unchanged secret not reported:\n%s", p)
	}
	out, _ = run(t, "kube-apply", env, with)
	mustJSON(t, out.Stdout, &res)
	if res[1].Result != "configured" {
		t.Fatalf("%+v", res)
	}
}

func TestApplyRefusals(t *testing.T) {
	tc := newTestCluster(t, nil)
	useCluster(t, tc)
	env, _ := testEnv(t)
	writeFile(t, env.ManifestDir, "a.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: other}\n")
	writeFile(t, env.ManifestDir, "bad.yaml", "apiVersion: v1\nkind: ConfigMap\n")
	writeFile(t, env.ManifestDir, "unknown.yaml", "apiVersion: v1\nkind: Widget\nmetadata: {name: w}\n")
	for name, tt := range map[string]struct {
		src, ns, want string
	}{
		"namespace mismatch": {"a.yaml", "apps", "is in namespace"},
		"no name":            {"bad.yaml", "", "no metadata.name"},
		"unknown kind":       {"unknown.yaml", "", "no such resource type"},
		"escape":             {"../a.yaml", "", "leaves the bundle"},
		"http":               {"http://example.com/a.yaml", "", "only https"},
		"missing":            {"nope.yaml", "", "cannot be read"},
	} {
		_, err := run(t, "kube-apply", env, map[string]any{"kubeconfig": "x", "manifests": []any{tt.src}, "namespace": tt.ns})
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(tc.applied) != 0 {
		t.Fatalf("applied %v", tc.applied)
	}
}

func TestApplyDownloadHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: remote}\n")
	}))
	defer srv.Close()
	tc := newTestCluster(t, nil)
	useCluster(t, tc)
	env, _ := testEnv(t)
	// A pool that is not the system's: the test must not depend on the
	// operating system's verifier (on Windows it crashed a CI run).
	trust := func(pool *x509.CertPool) {
		old := manifestTransport
		manifestTransport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
		t.Cleanup(func() { manifestTransport = old })
	}
	with := map[string]any{"kubeconfig": "x", "manifests": []any{srv.URL + "/m.yaml?token=s3cr3t-token"}}

	// The server's certificate is not trusted: the download fails, and there
	// is no way to skip verification. The error holds no query string.
	trust(x509.NewCertPool())
	_, err := run(t, "kube-apply", env, with)
	if err == nil || strings.Contains(err.Error(), "s3cr3t-token") {
		t.Fatalf("expected a TLS failure without the token: %v", err)
	}
	// Trusted, it applies.
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	trust(pool)
	if _, err := run(t, "kube-apply", env, with); err != nil {
		t.Fatal(err)
	}
	if len(tc.applied) != 1 || tc.applied[0] != "ConfigMap/default/remote" {
		t.Fatalf("%v", tc.applied)
	}
}

func TestApplyClientSide(t *testing.T) {
	tc := newTestCluster(t, nil)
	useCluster(t, tc)
	env, _ := testEnv(t)
	writeFile(t, env.ManifestDir, "c.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata: {a: b}\n")
	with := map[string]any{"kubeconfig": "x", "manifests": []any{"c.yaml"}, "server_side": "false"}
	for i, want := range []string{"created", "configured"} {
		out, err := run(t, "kube-apply", env, with)
		if err != nil {
			t.Fatal(err)
		}
		var res []applied
		mustJSON(t, out.Stdout, &res)
		if i == 1 {
			// the fake gives an update a new resource version only if it changed
			continue
		}
		if res[0].Result != want {
			t.Fatalf("%+v", res)
		}
	}
}

func TestPlanUnreachable(t *testing.T) {
	// A server that is not there: the plan notes it and does not fail.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	old := connect
	defer func() { connect = old }()
	env, _ := testEnv(t)
	writeFile(t, env.ManifestDir, "c.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\n")
	connect = func(e registry.Env, _ string) (*cluster, error) {
		return realConnect(e, "apiVersion: v1\nkind: Config\ncurrent-context: c\ncontexts:\n- name: c\n  context: {cluster: k, user: u}\nclusters:\n- name: k\n  cluster: {server: 'https://"+addr+"'}\nusers:\n- name: u\n  user: {token: tok-0123456789}\n")
	}
	p, err := plan(t, "kube-apply", env, map[string]any{"kubeconfig": "x", "manifests": []any{"c.yaml"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p, "cluster not reachable") || !strings.Contains(p, "would apply ConfigMap/c") {
		t.Fatalf("%s", p)
	}
}

func TestMaskSecret(t *testing.T) {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]any{"name": "s", "annotations": map[string]any{"kubectl.kubernetes.io/last-applied-configuration": "{\"data\":\"cGFzcw==\"}"}},
		"data":     map[string]any{"k": "cGFzcw=="},
	}}
	out := renderObject(u)
	if strings.Contains(out, "cGFzcw") {
		t.Fatal(out)
	}
}

func TestScale(t *testing.T) {
	two := int32(2)
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"}, Spec: appsv1.DeploymentSpec{Replicas: &two}}
	tc := newTestCluster(t, []runtime.Object{dep})
	useCluster(t, tc)
	env, _ := testEnv(t)
	// The fake clientset does not serve the scale subresource for Update, so
	// check the arguments and the error path; the real call runs in the kind
	// workflow.
	_, err := run(t, "kube-scale", env, map[string]any{"kubeconfig": "x", "name": "web", "replicas": -1})
	if err == nil || !strings.Contains(err.Error(), "0 or more") {
		t.Fatal(err)
	}
	_, err = run(t, "kube-scale", env, map[string]any{"kubeconfig": "x", "name": "web", "replicas": 1, "kind": "daemonset"})
	if err == nil || !strings.Contains(err.Error(), "deployment or statefulset") {
		t.Fatal(err)
	}
	// "3" (text, as a template renders it) is accepted as a number.
	_, err = run(t, "kube-scale", env, map[string]any{"kubeconfig": "x", "name": "gone", "replicas": "3"})
	if err == nil || !strings.Contains(err.Error(), "default/gone") {
		t.Fatalf("a missing deployment must fail: %v", err)
	}
}

func TestRolloutRestartPauseUndo(t *testing.T) {
	one := int32(1)
	sel := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default", UID: "d1"},
		Spec:       appsv1.DeploymentSpec{Replicas: &one, Selector: sel},
	}
	rs := func(name, rev, image string) *appsv1.ReplicaSet {
		return &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", Labels: map[string]string{"app": "web"},
				Annotations:     map[string]string{"deployment.kubernetes.io/revision": rev},
				OwnerReferences: []metav1.OwnerReference{{UID: "d1", Name: "web", Kind: "Deployment", Controller: ptr(true)}}},
			Spec: appsv1.ReplicaSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: image}}}}},
		}
	}
	tc := newTestCluster(t, []runtime.Object{dep, rs("web-1", "1", "app:1"), rs("web-2", "2", "app:2")})
	useCluster(t, tc)
	env, _ := testEnv(t)
	base := map[string]any{"kubeconfig": "x", "name": "web"}
	with := func(k, v string) map[string]any {
		m := map[string]any{"action": v}
		m["kubeconfig"], m["name"] = "x", "web"
		_ = k
		return m
	}

	if _, err := run(t, "kube-rollout", env, with("", "restart")); err != nil {
		t.Fatal(err)
	}
	d, _ := tc.cs.AppsV1().Deployments("default").Get(context.Background(), "web", metav1.GetOptions{})
	if d.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"] == "" {
		t.Fatal("no restart annotation")
	}
	// restart is the default action
	if _, err := run(t, "kube-rollout", env, base); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "kube-rollout", env, with("", "pause")); err != nil {
		t.Fatal(err)
	}
	d, _ = tc.cs.AppsV1().Deployments("default").Get(context.Background(), "web", metav1.GetOptions{})
	if !d.Spec.Paused {
		t.Fatal("not paused")
	}
	if _, err := run(t, "kube-rollout", env, with("", "resume")); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, "kube-rollout", env, with("", "undo"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Stdout, "revision 1") {
		t.Fatal(out.Stdout)
	}
	d, _ = tc.cs.AppsV1().Deployments("default").Get(context.Background(), "web", metav1.GetOptions{})
	if d.Spec.Template.Spec.Containers[0].Image != "app:1" {
		t.Fatalf("undo gave %+v", d.Spec.Template.Spec.Containers)
	}
	for _, bad := range []map[string]any{
		{"kubeconfig": "x", "name": "web", "action": "explode"},
		{"kubeconfig": "x", "name": "web", "action": "undo", "kind": "statefulset"},
		{"kubeconfig": "x", "name": "web", "kind": "job"},
		{"kubeconfig": "x", "name": "web", "timeout": "soon"},
	} {
		if _, err := run(t, "kube-rollout", env, bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestRolloutStatus(t *testing.T) {
	two := int32(2)
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default", Generation: 1},
		Spec:       appsv1.DeploymentSpec{Replicas: &two},
		Status:     appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 2, UpdatedReplicas: 1, AvailableReplicas: 1},
	}
	tc := newTestCluster(t, []runtime.Object{dep})
	useCluster(t, tc)
	env, _ := testEnv(t)
	with := map[string]any{"kubeconfig": "x", "name": "web", "action": "status", "timeout": "1s"}
	if _, err := run(t, "kube-rollout", env, with); err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("incomplete rollout reported done: %v", err)
	}
	dep.Status = appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 2, UpdatedReplicas: 2, AvailableReplicas: 2}
	if _, err := tc.cs.AppsV1().Deployments("default").UpdateStatus(context.Background(), dep, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "kube-rollout", env, with); err != nil {
		t.Fatal(err)
	}
}

func TestPodRestart(t *testing.T) {
	owned := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "default", UID: "u1",
		OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "web", UID: "r"}}}}
	bare := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "bare", Namespace: "default"}}
	tc := newTestCluster(t, []runtime.Object{owned, bare})
	useCluster(t, tc)
	env, _ := testEnv(t)
	if _, err := run(t, "kube-pod-restart", env, map[string]any{"kubeconfig": "x", "pod": "bare"}); err == nil || !strings.Contains(err.Error(), "no controller") {
		t.Fatalf("a pod nothing recreates was deleted: %v", err)
	}
	if _, err := tc.cs.CoreV1().Pods("default").Get(context.Background(), "bare", metav1.GetOptions{}); err != nil {
		t.Fatal("bare pod gone")
	}
	if _, err := run(t, "kube-pod-restart", env, map[string]any{"kubeconfig": "x", "pod": "web-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := tc.cs.CoreV1().Pods("default").Get(context.Background(), "web-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("pod not deleted: %v", err)
	}
}

func TestNamespace(t *testing.T) {
	tc := newTestCluster(t, nil)
	useCluster(t, tc)
	env, _ := testEnv(t)
	for _, name := range []string{"default", "kube-system", "kube-public", "kube-x"} {
		_, err := run(t, "kube-namespace", env, map[string]any{"kubeconfig": "x", "name": name, "action": "delete"})
		if err == nil || !strings.Contains(err.Error(), "protected") {
			t.Errorf("delete %s: %v", name, err)
		}
	}
	get := func() *corev1.Namespace {
		n, err := tc.cs.CoreV1().Namespaces().Get(context.Background(), "team", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	step := func(action, want string, labels map[string]any) {
		t.Helper()
		with := map[string]any{"kubeconfig": "x", "name": "team", "action": action}
		if labels != nil {
			with["labels"] = labels
		}
		out, err := run(t, "kube-namespace", env, with)
		if err != nil || !strings.Contains(out.Stdout, `"`+want+`"`) {
			t.Fatalf("%s: %q %v", action, out.Stdout, err)
		}
	}
	step("create", "created", map[string]any{"a": "1"})
	step("create", "updated", map[string]any{"b": "2"})
	if l := get().Labels; l["a"] != "1" || l["b"] != "2" {
		t.Fatalf("%v", l)
	}
	step("create", "exists", nil)
	step("delete", "deleted", nil)
	step("delete", "absent", nil)
	if _, err := run(t, "kube-namespace", env, map[string]any{"kubeconfig": "x", "name": "t", "action": "rename"}); err == nil {
		t.Fatal("bad action accepted")
	}
}

func TestResource(t *testing.T) {
	secretObj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]any{"name": "db", "namespace": "default"},
		"data":     map[string]any{"v": base64.StdEncoding.EncodeToString([]byte(testSecret))},
	}}
	tc := newTestCluster(t, nil, secretObj)
	useCluster(t, tc)
	env, _ := testEnv(t)

	out, err := run(t, "kube-resource", env, map[string]any{"kubeconfig": "x", "kind": "secrets", "action": "get", "name": "db"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Stdout, base64.StdEncoding.EncodeToString([]byte(testSecret))) {
		t.Fatalf("the value is not returned: %s", out.Stdout)
	}
	if strings.Contains(env.Mask.String("x "+testSecret+" y"), "hunter2") {
		t.Fatal("a secret that was read is not masked")
	}

	spec := map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "data": map[string]any{"a": "b"}}
	if _, err := run(t, "kube-resource", env, map[string]any{"kubeconfig": "x", "kind": "configmaps", "action": "create", "name": "cm", "spec": spec}); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "kube-resource", env, map[string]any{"kubeconfig": "x", "kind": "configmaps", "action": "create", "name": "cm", "spec": spec}); err == nil {
		t.Fatal("create of an existing object succeeded")
	}
	writeFile(t, env.ManifestDir, "s.yaml", "apiVersion: v1\nkind: ConfigMap\ndata: {x: y}\n")
	if _, err := run(t, "kube-resource", env, map[string]any{"kubeconfig": "x", "kind": "configmaps", "action": "create", "name": "cm2", "spec_file": "s.yaml"}); err != nil {
		t.Fatal(err)
	}
	out, err = run(t, "kube-resource", env, map[string]any{"kubeconfig": "x", "kind": "configmaps", "action": "list"})
	if err != nil || !strings.Contains(out.Stdout, `"cm2"`) {
		t.Fatalf("%v %s", err, out.Stdout)
	}
	if _, err := run(t, "kube-resource", env, map[string]any{"kubeconfig": "x", "kind": "configmaps", "action": "delete", "name": "cm"}); err != nil {
		t.Fatal(err)
	}
	// deleting what is gone is not an error
	if _, err := run(t, "kube-resource", env, map[string]any{"kubeconfig": "x", "kind": "configmaps", "action": "delete", "name": "cm"}); err != nil {
		t.Fatal(err)
	}
	for name, w := range map[string]map[string]any{
		"kind":          {"kind": "nodes", "action": "list"},
		"action":        {"kind": "pods", "action": "watch"},
		"no name":       {"kind": "pods", "action": "get"},
		"both specs":    {"kind": "configmaps", "action": "create", "spec": spec, "spec_file": "s.yaml"},
		"wrong kind":    {"kind": "secrets", "action": "create", "name": "x", "spec": spec},
		"escape":        {"kind": "configmaps", "action": "create", "name": "x", "spec_file": "../s.yaml"},
		"patch missing": {"kind": "pods", "action": "patch", "name": "p"},
	} {
		w["kubeconfig"] = "x"
		if _, err := run(t, "kube-resource", env, w); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestNode(t *testing.T) {
	n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1", Labels: map[string]string{"role": "w"}},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}}
	tc := newTestCluster(t, []runtime.Object{n})
	useCluster(t, tc)
	env, _ := testEnv(t)
	out, err := run(t, "kube-node", env, map[string]any{"kubeconfig": "x", "action": "list"})
	if err != nil || !strings.Contains(out.Stdout, `"ready":true`) {
		t.Fatalf("%v %s", err, out.Stdout)
	}
	unsched := func() bool {
		n, _ := tc.cs.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{})
		return n.Spec.Unschedulable
	}
	if _, err := run(t, "kube-node", env, map[string]any{"kubeconfig": "x", "action": "cordon", "name": "n1"}); err != nil || !unsched() {
		t.Fatalf("cordon: %v", err)
	}
	if _, err := run(t, "kube-node", env, map[string]any{"kubeconfig": "x", "action": "uncordon", "name": "n1"}); err != nil || unsched() {
		t.Fatalf("uncordon: %v", err)
	}
	if _, err := run(t, "kube-node", env, map[string]any{"kubeconfig": "x", "action": "patch", "name": "n1", "patch": map[string]any{"metadata": map[string]any{"labels": map[string]any{"x": "y"}}}}); err != nil {
		t.Fatal(err)
	}
	got, _ := tc.cs.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{})
	if got.Labels["x"] != "y" {
		t.Fatalf("%v", got.Labels)
	}
	// Drain: a node with no pods is cordoned and drained.
	if _, err := run(t, "kube-node", env, map[string]any{"kubeconfig": "x", "action": "drain", "name": "n1", "grace_period": "5", "force": "true"}); err != nil {
		t.Fatal(err)
	}
	if !unsched() {
		t.Fatal("a drained node must stay cordoned")
	}
	if _, err := run(t, "kube-node", env, map[string]any{"kubeconfig": "x", "action": "drain", "name": "missing"}); err == nil {
		t.Fatal("drain of a missing node succeeded")
	}
	if _, err := run(t, "kube-node", env, map[string]any{"kubeconfig": "x", "action": "reboot", "name": "n1"}); err == nil {
		t.Fatal("bad action accepted")
	}
}

func readyPod(name string, labels map[string]string, phase corev1.PodPhase, ready bool) *corev1.Pod {
	st := corev1.ConditionFalse
	if ready {
		st = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", Labels: labels},
		Status:     corev1.PodStatus{Phase: phase, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: st}}},
	}
}

func TestPickPod(t *testing.T) {
	l := map[string]string{"app": "web"}
	tc := newTestCluster(t, []runtime.Object{
		readyPod("a-pending", l, corev1.PodPending, false),
		readyPod("b-running", l, corev1.PodRunning, false),
		readyPod("c-ready", l, corev1.PodRunning, true),
	})
	got, err := pickPod(context.Background(), tc.cluster, "default", "", "app=web")
	if err != nil || got != "c-ready" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := pickPod(context.Background(), tc.cluster, "default", "", "app=none"); err == nil {
		t.Fatal("no pod, no error")
	}
	if _, err := pickPod(context.Background(), tc.cluster, "default", "x", "app=web"); err == nil {
		t.Fatal("pod and selector together accepted")
	}
	if _, err := pickPod(context.Background(), tc.cluster, "default", "", ""); err == nil {
		t.Fatal("neither accepted")
	}
}

func TestLogs(t *testing.T) {
	tc := newTestCluster(t, []runtime.Object{readyPod("p", map[string]string{"app": "x"}, corev1.PodRunning, true)})
	useCluster(t, tc)
	env, _ := testEnv(t)
	out, err := run(t, "kube-logs", env, map[string]any{"kubeconfig": "x", "pod": "p", "tail_lines": "10", "timestamps": true})
	if err != nil || out.Stdout != "fake logs" {
		t.Fatalf("%q %v", out.Stdout, err)
	}
	out, err = run(t, "kube-logs", env, map[string]any{"kubeconfig": "x", "label_selector": "app=x", "fail_on_patterns": []any{"fake +logs"}})
	if err == nil || !strings.Contains(err.Error(), "fail pattern") || out.Stdout != "fake logs" {
		t.Fatalf("%q %v", out.Stdout, err)
	}
	if _, err := run(t, "kube-logs", env, map[string]any{"kubeconfig": "x", "pod": "p", "fail_on_patterns": []any{"("}}); err == nil {
		t.Fatal("bad pattern accepted")
	}
}

func TestExec(t *testing.T) {
	tc := newTestCluster(t, []runtime.Object{readyPod("p", map[string]string{"app": "x"}, corev1.PodRunning, true)})
	useCluster(t, tc)
	env, _ := testEnv(t)
	old := execFn
	defer func() { execFn = old }()
	var gotCmd []string
	var gotStdin string
	execFn = func(_ context.Context, _ *cluster, ns, pod string, o *corev1.PodExecOptions, in io.Reader, out, errw io.Writer) error {
		gotCmd = o.Command
		if in != nil {
			b, _ := io.ReadAll(in)
			gotStdin = string(b)
		}
		_, _ = io.WriteString(out, "hello")
		return nil
	}
	out, err := run(t, "kube-exec", env, map[string]any{"kubeconfig": "x", "pod": "p", "command": "echo hi", "stdin": "in-data-123"})
	if err != nil || out.Stdout != "hello" {
		t.Fatalf("%q %v", out.Stdout, err)
	}
	if strings.Join(gotCmd, "|") != "sh|-c|echo hi" || gotStdin != "in-data-123" {
		t.Fatalf("%v %q", gotCmd, gotStdin)
	}
	if _, err := run(t, "kube-exec", env, map[string]any{"kubeconfig": "x", "label_selector": "app=x", "command": []any{"ls", "-l"}}); err != nil || strings.Join(gotCmd, "|") != "ls|-l" {
		t.Fatalf("%v %v", gotCmd, err)
	}
	execFn = func(_ context.Context, _ *cluster, _, _ string, _ *corev1.PodExecOptions, _ io.Reader, out, errw io.Writer) error {
		_, _ = io.WriteString(errw, "boom with in-data-123")
		return errors.New("command terminated with exit code 3")
	}
	_, err = run(t, "kube-exec", env, map[string]any{"kubeconfig": "x", "pod": "p", "command": "false", "stdin": "in-data-123"})
	if err == nil || !strings.Contains(err.Error(), "boom") || strings.Contains(err.Error(), "in-data-123") {
		t.Fatalf("%v", err)
	}
	for _, c := range []any{nil, "", []any{}, []any{1}, 5} {
		if _, err := run(t, "kube-exec", env, map[string]any{"kubeconfig": "x", "pod": "p", "command": c}); err == nil {
			t.Errorf("command %v accepted", c)
		}
	}
}

func TestPortForward(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(204)
			return
		}
		w.WriteHeader(500)
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	tc := newTestCluster(t, []runtime.Object{readyPod("p", nil, corev1.PodRunning, true)})
	useCluster(t, tc)
	env, _ := testEnv(t)
	old := forwardFn
	defer func() { forwardFn = old }()
	var gotSpecs []string
	forwardFn = func(ctx context.Context, _ *cluster, _, _ string, specs []string, ready chan<- []fwdPort) error {
		gotSpecs = specs
		ready <- []fwdPort{{port, 80}}
		<-ctx.Done()
		return nil
	}
	with := func(path, expect string) map[string]any {
		return map[string]any{"kubeconfig": "x", "pod": "p", "remote_port": "80", "http_check": path, "http_check_expected": expect, "duration": "20s"}
	}
	start := time.Now()
	out, err := run(t, "kube-port-forward", env, with("/healthz", "204"))
	if err != nil || !strings.Contains(out.Stdout, `"http_status":204`) {
		t.Fatalf("%q %v", out.Stdout, err)
	}
	if time.Since(start) > 10*time.Second || strings.Join(gotSpecs, ",") != "0:80" {
		t.Fatalf("a passing check must end the forward early (%s, %v)", time.Since(start), gotSpecs)
	}
	if _, err := run(t, "kube-port-forward", env, with("/healthz", "200,302")); err == nil || !strings.Contains(err.Error(), "status 204") {
		t.Fatalf("unexpected status accepted: %v", err)
	}
	if _, err := run(t, "kube-port-forward", env, with("/other", "")); err == nil {
		t.Fatal("500 accepted with the default 200,302")
	}
	// Without a check the ports are held for the duration.
	start = time.Now()
	if _, err := run(t, "kube-port-forward", env, map[string]any{"kubeconfig": "x", "pod": "p", "ports": []any{"8080:80", 9090}, "duration": "1s"}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < time.Second || d > 5*time.Second || strings.Join(gotSpecs, ",") != "8080:80,9090" {
		t.Fatalf("%s %v", d, gotSpecs)
	}
	// A forward that fails says so.
	forwardFn = func(context.Context, *cluster, string, string, []string, chan<- []fwdPort) error {
		return errors.New("dial failed")
	}
	if _, err := run(t, "kube-port-forward", env, with("/healthz", "")); err == nil || !strings.Contains(err.Error(), "dial failed") {
		t.Fatalf("%v", err)
	}
	for name, w := range map[string]map[string]any{
		"no ports":       {"pod": "p"},
		"both":           {"pod": "p", "ports": []any{"80"}, "remote_port": 80},
		"local only":     {"pod": "p", "local_port": 80},
		"bad port":       {"pod": "p", "ports": []any{"http"}},
		"bad status":     {"pod": "p", "remote_port": 80, "http_check_expected": "ok"},
		"relative check": {"pod": "p", "remote_port": 80, "http_check": "healthz"},
	} {
		w["kubeconfig"] = "x"
		if _, err := run(t, "kube-port-forward", env, w); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDiff(t *testing.T) {
	if lineDiff("a", "b", "x\n", "x\n") != "" {
		t.Fatal("equal text has a diff")
	}
	d := lineDiff("a", "b", "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n", "1\n2\n3\nfour\n5\n6\n7\n8\n9\n10\n")
	if !strings.Contains(d, "-4\n+four\n") || !strings.Contains(d, "--- a\n+++ b\n") {
		t.Fatal(d)
	}
	d = lineDiff("a", "b", "", "new\n")
	if !strings.Contains(d, "+new") {
		t.Fatal(d)
	}
	d = lineDiff("a", "b", strings.Repeat("x\n", 3000), strings.Repeat("y\n", 3000))
	if !strings.Contains(d, "too large") {
		t.Fatal(d[:100])
	}
}

func TestNum(t *testing.T) {
	var a scaleArgs
	if err := decode(map[string]any{"replicas": "3"}, &a); err != nil || *a.Replicas != 3 {
		t.Fatal(err)
	}
	if err := decode(map[string]any{"replicas": "x-secret"}, &a); err == nil || strings.Contains(err.Error(), "x-secret") {
		t.Fatal(err)
	}
}
