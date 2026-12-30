package kube

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"helm.sh/helm/v4/pkg/action"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/cli"
	kubefake "helm.sh/helm/v4/pkg/kube/fake"
	"helm.sh/helm/v4/pkg/registry"
	"helm.sh/helm/v4/pkg/storage"
	"helm.sh/helm/v4/pkg/storage/driver"

	reg "github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

// helmFake is a helm configuration with an in-memory release store and a kube
// client that only prints, so that a release is recorded but no cluster is
// needed. It is shared by every helmConnect call of a test, like a cluster.
type helmFake struct {
	cfg       *action.Configuration
	reachable bool
}

func useHelm(t *testing.T) *helmFake {
	t.Helper()
	rc, err := registry.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	f := &helmFake{reachable: true, cfg: &action.Configuration{
		Releases:       storage.Init(driver.NewMemory()),
		KubeClient:     &kubefake.PrintingKubeClient{Out: io.Discard},
		Capabilities:   common.DefaultCapabilities,
		RegistryClient: rc,
	}}
	old := helmConnect
	helmConnect = func(env reg.Env, kubeconfig, ns string) (*helmEnv, error) {
		cfg := &action.Configuration{
			Releases:       f.cfg.Releases,
			KubeClient:     f.cfg.KubeClient,
			Capabilities:   f.cfg.Capabilities,
			RegistryClient: rc,
		}
		if !f.reachable {
			cfg.KubeClient = unreachable{&kubefake.PrintingKubeClient{Out: io.Discard}}
		}
		return &helmEnv{cfg: cfg, settings: cli.New(), reg: rc}, nil
	}
	t.Cleanup(func() { helmConnect = old })
	return f
}

// unreachable is a kube client for a cluster that does not answer.
type unreachable struct{ *kubefake.PrintingKubeClient }

func (unreachable) IsReachable() error { return errors.New("connection refused") }

func writeChart(t *testing.T, dir, name, version, cm string) {
	t.Helper()
	root := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Join(root, "templates"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "Chart.yaml", "apiVersion: v2\nname: "+name+"\nversion: "+version+"\nappVersion: \"1.0\"\n")
	writeFile(t, root, "values.yaml", "mode: default\nreplicas: 1\nlabels:\n  a: one\n  b: two\npassword: change-me-please\n")
	writeFile(t, filepath.Join(root, "templates"), "cm.yaml", cm)
}

const chartCM = `apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}-cm
data:
  mode: {{ .Values.mode | quote }}
  replicas: {{ .Values.replicas | quote }}
  labels: {{ .Values.labels | toJson | quote }}
---
apiVersion: v1
kind: Secret
metadata:
  name: {{ .Release.Name }}-secret
stringData:
  password: {{ .Values.password | quote }}
`

func TestHelmInstallUpgradeGetValuesDelete(t *testing.T) {
	f := useHelm(t)
	env, _ := testEnv(t)
	writeChart(t, env.ManifestDir, "app", "0.1.0", chartCM)
	base := func(extra map[string]any) map[string]any {
		m := map[string]any{"kubeconfig": "x", "release": "web", "chart": "app", "namespace": "apps", "timeout": "30s"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	out, err := run(t, "helm", env, base(nil))
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	mustJSON(t, out.Stdout, &s)
	if s["revision"].(float64) != 1 || s["chart"] != "app" || s["status"] != "deployed" {
		t.Fatalf("%v", s)
	}
	// The same call again is an upgrade, not an error ("upgrade-or-install").
	out, err = run(t, "helm", env, base(map[string]any{"action": "upgrade", "values": map[string]any{"mode": "fast"}}))
	if err != nil {
		t.Fatal(err)
	}
	mustJSON(t, out.Stdout, &s)
	if s["revision"].(float64) != 2 {
		t.Fatalf("%v", s)
	}
	out, err = run(t, "helm", env, base(map[string]any{"action": "get-values"}))
	if err != nil || !strings.Contains(out.Stdout, `"mode":"fast"`) {
		t.Fatalf("%q %v", out.Stdout, err)
	}
	if _, err := run(t, "helm", env, base(map[string]any{"action": "delete"})); err != nil {
		t.Fatal(err)
	}
	if _, err := f.cfg.Releases.Last("web"); !errors.Is(err, driver.ErrReleaseNotFound) {
		t.Fatalf("release still there: %v", err)
	}
	// Deleting what is not there is not an error.
	if _, err := run(t, "helm", env, base(map[string]any{"action": "delete"})); err != nil {
		t.Fatal(err)
	}
}

func TestHelmValuesMergeOrder(t *testing.T) {
	env, _ := testEnv(t)
	writeFile(t, env.ManifestDir, "one.yaml", "mode: file1\nlabels: {a: f1, c: f1}\nreplicas: 1\n")
	writeFile(t, env.ManifestDir, "two.yaml", "mode: file2\nlabels: {a: f2}\n")
	a := helmArgs{
		ValuesFiles: []string{"one.yaml", "two.yaml"},
		Values:      map[string]any{"labels": map[string]any{"b": "values"}, "replicas": 5},
		Set:         []any{"labels.a=set", "extra={x,y}"},
	}
	m, err := a.valuesMap(env)
	if err != nil {
		t.Fatal(err)
	}
	l := m["labels"].(map[string]any)
	// files in order, then values, then set; maps merge deeply.
	if m["mode"] != "file2" || l["a"] != "set" || l["b"] != "values" || l["c"] != "f1" || m["replicas"] != 5 {
		t.Fatalf("%v", m)
	}
	if got := m["extra"].([]any); len(got) != 2 {
		t.Fatalf("%v", m["extra"])
	}
	// the map form of set: a comma is part of the value
	a = helmArgs{Set: map[string]any{"a.b": "x,y", "n": "3"}}
	if m, err = a.valuesMap(env); err != nil || m["a"].(map[string]any)["b"] != "x,y" || m["n"] != int64(3) {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []helmArgs{
		{ValuesFiles: []string{"../one.yaml"}},
		{ValuesFiles: []string{"nope.yaml"}},
		{Values: 5},
		{Set: []any{"=bad,,"}},
		{Set: 5},
	} {
		if _, err := bad.valuesMap(env); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	a = helmArgs{Set: []any{"password=sup3r-secret-value-x\\"}}
	_, err = a.valuesMap(env)
	if err != nil && strings.Contains(err.Error(), "sup3r") {
		t.Fatal("the error quotes the value")
	}
}

func TestHelmChartRules(t *testing.T) {
	env, _ := testEnv(t)
	writeChart(t, env.ManifestDir, "app", "0.1.0", chartCM)
	ok := []helmArgs{
		{Chart: "app"},
		{Chart: "oci://registry.example.com/charts/app", Version: "1.2.3"},
		{Chart: "oci://registry.example.com/charts/app@sha256:" + strings.Repeat("a", 64)},
		{Chart: "app2", RepoURL: "https://charts.example.com", Version: "v1.2.3-rc.1"},
	}
	for _, a := range ok {
		if a.Chart == "app" {
			if r, err := a.resolveChart(env); err != nil || !r.local {
				t.Errorf("%+v: %v", a, err)
			}
			continue
		}
		if _, err := a.resolveChart(env); err != nil {
			t.Errorf("%+v: %v", a, err)
		}
	}
	bad := map[string]helmArgs{
		"empty":                {},
		"oci no version":       {Chart: "oci://r.example.com/a"},
		"oci tag":              {Chart: "oci://r.example.com/a", Version: "latest"},
		"oci range":            {Chart: "oci://r.example.com/a", Version: "^1.2.0"},
		"oci with repo":        {Chart: "oci://r.example.com/a", Version: "1.0.0", RepoURL: "https://x"},
		"not in bundle":        {Chart: "stable/nginx", Version: "1.0.0"},
		"repo http":            {Chart: "nginx", RepoURL: "http://charts.example.com", Version: "1.0.0"},
		"repo unpinned":        {Chart: "nginx", RepoURL: "https://charts.example.com"},
		"repo range":           {Chart: "nginx", RepoURL: "https://charts.example.com", Version: ">=1.0.0"},
		"repo name with slash": {Chart: "stable/nginx", RepoURL: "https://charts.example.com", Version: "1.0.0"},
		"path escape":          {Chart: "../app"},
	}
	for name, a := range bad {
		if _, err := a.resolveChart(env); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestHelmRefusals(t *testing.T) {
	useHelm(t)
	env, _ := testEnv(t)
	for name, w := range map[string]map[string]any{
		"action":     {"kubeconfig": "x", "release": "r", "chart": "app", "action": "rollback"},
		"no chart":   {"kubeconfig": "x", "release": "r"},
		"timeout":    {"kubeconfig": "x", "release": "r", "chart": "app", "timeout": "-1s"},
		"unpinned":   {"kubeconfig": "x", "release": "r", "chart": "oci://r.example.com/a"},
		"no release": {"kubeconfig": "x", "release": "", "chart": "app"},
	} {
		if _, err := run(t, "helm", env, w); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestHelmPlan(t *testing.T) {
	f := useHelm(t)
	env, _ := testEnv(t)
	writeChart(t, env.ManifestDir, "app", "0.1.0", chartCM)
	with := func(extra map[string]any) map[string]any {
		m := map[string]any{"kubeconfig": "x", "release": "web", "chart": "app", "namespace": "apps"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	// No release yet: the plan lists what an install creates, and stores nothing.
	p, err := plan(t, "helm", env, with(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p, "would be installed") || !strings.Contains(p, "ConfigMap/web-cm") {
		t.Fatalf("%s", p)
	}
	if _, err := f.cfg.Releases.Last("web"); !errors.Is(err, driver.ErrReleaseNotFound) {
		t.Fatalf("plan stored a release: %v", err)
	}
	if _, err := run(t, "helm", env, with(map[string]any{"set": map[string]any{"password": "first-secret-value"}})); err != nil {
		t.Fatal(err)
	}
	// Same input: no change.
	p, err = plan(t, "helm", env, with(map[string]any{"set": map[string]any{"password": "first-secret-value"}}))
	if err != nil || !strings.Contains(p, "no change") {
		t.Fatalf("%q %v", p, err)
	}
	// Changed value and a changed secret: the diff shows the first, and the
	// secret's values are hidden.
	p, err = plan(t, "helm", env, with(map[string]any{"values": map[string]any{"mode": "fast"}, "set": map[string]any{"password": "second-secret-value"}}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p, "would be upgraded from revision 1") || !strings.Contains(p, "ConfigMap/web-cm: would change") ||
		!strings.Contains(p, "+  mode: fast") || !strings.Contains(p, "-  mode: default") {
		t.Fatalf("%s", p)
	}
	for _, s := range []string{"first-secret-value", "second-secret-value"} {
		if strings.Contains(p, s) {
			t.Fatalf("secret %q in the plan:\n%s", s, p)
		}
	}
	// the secret changed, but its values show as ***, so the diff is empty
	if strings.Contains(p, "Secret/web-secret: would change") {
		t.Fatalf("a hidden secret value produced a diff:\n%s", p)
	}
	if r, _ := f.cfg.Releases.Last("web"); r == nil {
		t.Fatal("release lost")
	}
	hist, _ := f.cfg.Releases.History("web")
	if len(hist) != 1 {
		t.Fatalf("plan stored a revision: %d", len(hist))
	}
	// A removed resource
	writeChart(t, env.ManifestDir, "app", "0.2.0", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-cm\ndata:\n  mode: x\n")
	p, err = plan(t, "helm", env, with(nil))
	if err != nil || !strings.Contains(p, "Secret/web-secret: would be removed") {
		t.Fatalf("%q %v", p, err)
	}
	if p, err := plan(t, "helm", env, with(map[string]any{"action": "delete"})); err != nil || !strings.Contains(p, "would delete") {
		t.Fatalf("%q %v", p, err)
	}
}

func TestHelmPlanUnreachable(t *testing.T) {
	f := useHelm(t)
	f.reachable = false
	env, _ := testEnv(t)
	writeChart(t, env.ManifestDir, "app", "0.1.0", chartCM)
	p, err := plan(t, "helm", env, map[string]any{"kubeconfig": "x", "release": "web", "chart": "app", "set": map[string]any{"password": "never-show-this-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p, "cluster cannot be reached") || !strings.Contains(p, "ConfigMap/web-cm") {
		t.Fatalf("%s", p)
	}
	if strings.Contains(p, "never-show-this-1") {
		t.Fatalf("secret in the plan:\n%s", p)
	}
}

func TestHelmErrorsDoNotLeakValues(t *testing.T) {
	useHelm(t)
	env, _ := testEnv(t)
	// A template that fails with a value in its message.
	writeChart(t, env.ManifestDir, "app", "0.1.0", `{{ fail (printf "bad %s" .Values.password) }}`)
	_, err := run(t, "helm", env, map[string]any{"kubeconfig": "x", "release": "web", "chart": "app", "set": map[string]any{"password": "leaky-secret-value"}})
	if err == nil {
		t.Fatal("expected a failure")
	}
	if strings.Contains(err.Error(), "leaky-secret-value") {
		t.Fatalf("the error holds a value: %v", err)
	}
}

func TestHelmContextIsNotCancelledAfterStop(t *testing.T) {
	// Before stop: the parent and the limit both cancel it.
	parent, cancel := context.WithCancel(context.Background())
	ctx, stop := helmContext(parent, time.Hour)
	defer stop()
	cancel()
	<-ctx.Done()
	ctx, stop = helmContext(context.Background(), time.Millisecond)
	defer stop()
	<-ctx.Done()
	if !errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
		t.Fatalf("cause: %v", context.Cause(ctx))
	}

	// After stop: neither does.
	parent, cancel = context.WithCancel(context.Background())
	ctx, stop = helmContext(parent, 20*time.Millisecond)
	stop()
	cancel()
	select {
	case <-ctx.Done():
		t.Fatal("cancelled after stop")
	case <-time.After(100 * time.Millisecond):
	}
}
