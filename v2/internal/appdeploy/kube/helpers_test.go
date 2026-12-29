package kube

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// kinds the fake cluster knows.
var testKinds = []struct {
	gvk        schema.GroupVersionKind
	namespaced bool
	resource   string
}{
	{schema.GroupVersionKind{Version: "v1", Kind: "Namespace"}, false, "namespaces"},
	{schema.GroupVersionKind{Version: "v1", Kind: "ConfigMap"}, true, "configmaps"},
	{schema.GroupVersionKind{Version: "v1", Kind: "Secret"}, true, "secrets"},
	{schema.GroupVersionKind{Version: "v1", Kind: "Service"}, true, "services"},
	{schema.GroupVersionKind{Version: "v1", Kind: "Pod"}, true, "pods"},
	{schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}, true, "deployments"},
}

// testCluster is a fake API server. Apply requests are handled by a reactor,
// since the fake client cannot merge a server-side apply.
type testCluster struct {
	*cluster
	dyn *dynfake.FakeDynamicClient
	cs  *kubefake.Clientset
	// applied lists the objects that were applied for real, in order.
	applied []string
}

func newTestCluster(t *testing.T, typed []runtime.Object, dynObjs ...runtime.Object) *testCluster {
	t.Helper()
	mapper := meta.NewDefaultRESTMapper(nil)
	scheme := runtime.NewScheme()
	listKinds := map[schema.GroupVersionResource]string{}
	for _, k := range testKinds {
		scope := meta.RESTScopeRoot
		if k.namespaced {
			scope = meta.RESTScopeNamespace
		}
		mapper.Add(k.gvk, scope)
		gvr := k.gvk.GroupVersion().WithResource(k.resource)
		listKinds[gvr] = k.gvk.Kind + "List"
		scheme.AddKnownTypeWithName(k.gvk, &unstructured.Unstructured{})
		scheme.AddKnownTypeWithName(k.gvk.GroupVersion().WithKind(k.gvk.Kind+"List"), &unstructured.UnstructuredList{})
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, dynObjs...)
	tc := &testCluster{dyn: dyn, cs: kubefake.NewClientset(typed...)}
	// The fake GetLogs records a "get pods/log" action that the object tracker
	// has no case for. Its default case formats the action, so fmt calls String
	// on the nil SinceTime of PodLogOptions, takes a nil pointer fault and
	// recovers. On Windows a recovered fault is handled on the goroutine's own
	// stack and can run past its bottom, which crashes the test binary
	// (golang/go#81238). Answering here keeps the tracker out of it.
	tc.cs.PrependReactor("get", "pods", func(a clienttesting.Action) (bool, runtime.Object, error) {
		return a.GetSubresource() == "log", &runtime.Unknown{Raw: []byte("fake logs")}, nil
	})
	dyn.PrependReactor("patch", "*", func(a clienttesting.Action) (bool, runtime.Object, error) {
		pa := a.(clienttesting.PatchActionImpl)
		if pa.GetPatchType() != types.ApplyPatchType {
			return false, nil, nil
		}
		var m map[string]any
		if err := json.Unmarshal(pa.GetPatch(), &m); err != nil {
			return true, nil, err
		}
		obj := &unstructured.Unstructured{Object: m}
		gvr := pa.GetResource()
		tr := dyn.Tracker()
		live, err := tr.Get(gvr, pa.GetNamespace(), pa.GetName())
		dry := len(pa.PatchOptions.DryRun) > 0
		if err == nil {
			l := live.(*unstructured.Unstructured)
			merged := mergeMaps(l.Object, obj.Object)
			if equalJSON(merged, l.Object) {
				return true, l, nil
			}
			obj = &unstructured.Unstructured{Object: merged}
			obj.SetResourceVersion(l.GetResourceVersion() + "1")
			if !dry {
				tc.applied = append(tc.applied, label(obj))
				return true, obj, tr.Update(gvr, obj, pa.GetNamespace())
			}
			return true, obj, nil
		}
		obj.SetResourceVersion("1")
		if !dry {
			tc.applied = append(tc.applied, label(obj))
			return true, obj, tr.Create(gvr, obj, pa.GetNamespace())
		}
		return true, obj, nil
	})
	tc.cluster = &cluster{cs: tc.cs, dyn: dyn, mapper: mapper}
	return tc
}

func equalJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// useCluster makes connect return tc.
func useCluster(t *testing.T, tc *testCluster) {
	t.Helper()
	old := connect
	connect = func(registry.Env, string) (*cluster, error) { return tc.cluster, nil }
	t.Cleanup(func() { connect = old })
}

func testEnv(t *testing.T) (registry.Env, *strings.Builder) {
	t.Helper()
	var log strings.Builder
	mask := &secret.Masker{}
	return registry.Env{
		ManifestDir: t.TempDir(),
		WorkDir:     t.TempDir(),
		Log:         joblog.New(&log, "job", 1, mask),
		Mask:        mask,
	}, &log
}

func run(t *testing.T, name string, env registry.Env, with map[string]any) (registry.Output, error) {
	t.Helper()
	a, err := registry.Get(name, []string{name})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Check(with); err != nil {
		return registry.Output{}, err
	}
	return a.Run(context.Background(), env, with)
}

func plan(t *testing.T, name string, env registry.Env, with map[string]any) (string, error) {
	t.Helper()
	a, err := registry.Get(name, []string{name})
	if err != nil {
		t.Fatal(err)
	}
	p, ok := a.(registry.Planner)
	if !ok {
		t.Fatalf("%s has no Plan", name)
	}
	return p.Plan(context.Background(), env, with)
}

func mustJSON(t *testing.T, s string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(s), v); err != nil {
		t.Fatalf("output %q: %v", s, err)
	}
}
