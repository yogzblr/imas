package kube

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

type resourceArgs struct {
	Kubeconfig string `json:"kubeconfig"`
	Kind       string `json:"kind"`
	Action     string `json:"action"`
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
	Spec       any    `json:"spec"`
	SpecFile   string `json:"spec_file"`
	Patch      any    `json:"patch"`
}

// resourceKinds are the kinds kube-resource handles, by the names the
// workflow uses.
var resourceKinds = map[string]struct {
	gvr  schema.GroupVersionResource
	kind string
}{
	"pods":         {schema.GroupVersionResource{Version: "v1", Resource: "pods"}, "Pod"},
	"configmaps":   {schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}, "ConfigMap"},
	"secrets":      {schema.GroupVersionResource{Version: "v1", Resource: "secrets"}, "Secret"},
	"services":     {schema.GroupVersionResource{Version: "v1", Resource: "services"}, "Service"},
	"deployments":  {schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}, "Deployment"},
	"daemonsets":   {schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}, "DaemonSet"},
	"statefulsets": {schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}, "StatefulSet"},
}

func init() {
	register(act{name: "kube-resource", proto: &resourceArgs{}, required: []string{"kubeconfig", "kind", "action"}, run: runResource}, "kube-resource")
}

func runResource(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	var a resourceArgs
	if err := decode(with, &a); err != nil {
		return registry.Output{}, err
	}
	k, ok := resourceKinds[strings.ToLower(a.Kind)]
	if !ok {
		return registry.Output{}, fmt.Errorf("kind %q is not one of pods, configmaps, secrets, deployments, daemonsets, statefulsets, services", a.Kind)
	}
	if !contains([]string{"list", "get", "create", "delete", "patch"}, a.Action) {
		return registry.Output{}, fmt.Errorf("action %q is not list, get, create, delete or patch", a.Action)
	}
	if a.Action != "list" && a.Action != "create" && a.Name == "" {
		return registry.Output{}, fmt.Errorf("%s needs a name", a.Action)
	}
	var obj *unstructured.Unstructured
	if a.Action == "create" {
		var err error
		if obj, err = a.object(env, k.kind); err != nil {
			return registry.Output{}, err
		}
		if a.Name != "" && obj.GetName() != "" && obj.GetName() != a.Name {
			return registry.Output{}, errors.New("name differs from metadata.name in spec")
		}
		if obj.GetName() == "" {
			obj.SetName(a.Name)
		}
		if obj.GetName() == "" {
			return registry.Output{}, errors.New("create needs a name")
		}
	}
	var patch []byte
	if a.Action == "patch" {
		var err error
		if patch, err = a.patchBytes(); err != nil {
			return registry.Output{}, err
		}
	}
	c, err := connect(env, a.Kubeconfig)
	if err != nil {
		return registry.Output{}, err
	}
	ns := nsOr(a.Namespace)
	ri := c.dyn.Resource(k.gvr).Namespace(ns)
	what := fmt.Sprintf("%s %s/%s", k.kind, ns, a.Name)
	var res any
	switch a.Action {
	case "list":
		l, err := ri.List(ctx, metav1.ListOptions{})
		if err != nil {
			return registry.Output{}, fmt.Errorf("%s: %s", k.kind, apiMessage(err))
		}
		items := make([]any, 0, len(l.Items))
		for i := range l.Items {
			items = append(items, c.shown(env, &l.Items[i]))
		}
		res = map[string]any{"items": items}
	case "get":
		o, err := ri.Get(ctx, a.Name, metav1.GetOptions{})
		if err != nil {
			return registry.Output{}, fmt.Errorf("%s: %s", what, apiMessage(err))
		}
		res = c.shown(env, o)
	case "create":
		obj.SetNamespace(ns)
		o, err := ri.Create(ctx, obj, metav1.CreateOptions{FieldManager: "appdeploy"})
		if err != nil {
			return registry.Output{}, fmt.Errorf("%s: %s", label(obj), apiMessage(err))
		}
		res = c.shown(env, o)
	case "delete":
		if err := ri.Delete(ctx, a.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return registry.Output{}, fmt.Errorf("%s: %s", what, apiMessage(err))
		}
		res = map[string]any{"kind": k.kind, "name": a.Name, "namespace": ns, "deleted": true}
	case "patch":
		// Built-in kinds only, so a strategic merge patch is understood.
		o, err := ri.Patch(ctx, a.Name, types.StrategicMergePatchType, patch, metav1.PatchOptions{FieldManager: "appdeploy"})
		if err != nil {
			return registry.Output{}, fmt.Errorf("%s: %s", what, apiMessage(err))
		}
		res = c.shown(env, o)
	}
	b, err := json.Marshal(res)
	if err != nil {
		return registry.Output{}, errors.New("result cannot be encoded")
	}
	return registry.Output{Stdout: capOutput(env.Mask, string(b))}, nil
}

// shown is what an object contributes to the step output. A Secret's values
// are returned as they are, since a workflow may need them, and are
// registered with the masker so that no log or error holds them.
func (c *cluster) shown(env registry.Env, u *unstructured.Unstructured) map[string]any {
	o := u.DeepCopy()
	unstructured.RemoveNestedField(o.Object, "metadata", "managedFields")
	if o.GetKind() == "Secret" {
		if m, ok, _ := unstructured.NestedStringMap(o.Object, "data"); ok {
			for _, v := range m {
				env.Mask.Add(v)
				if d, err := base64.StdEncoding.DecodeString(v); err == nil {
					env.Mask.Add(string(d))
				}
			}
		}
		if m, ok, _ := unstructured.NestedStringMap(o.Object, "stringData"); ok {
			for _, v := range m {
				env.Mask.Add(v)
			}
		}
	}
	return o.Object
}

// object is the object to create: spec or the file spec_file, which holds the
// whole object. The kind must match.
func (a *resourceArgs) object(env registry.Env, kind string) (*unstructured.Unstructured, error) {
	var raw []byte
	switch {
	case a.Spec != nil && a.SpecFile != "":
		return nil, errors.New("give spec or spec_file, not both")
	case a.Spec != nil:
		if s, ok := a.Spec.(string); ok {
			raw = []byte(s)
		} else {
			raw, _ = json.Marshal(a.Spec)
		}
	case a.SpecFile != "":
		p, err := within(env.ManifestDir, a.SpecFile)
		if err != nil {
			return nil, fmt.Errorf("spec_file: %w", err)
		}
		if raw, err = os.ReadFile(p); err != nil {
			return nil, errors.New("spec_file cannot be read")
		}
	default:
		return nil, errors.New("create needs spec or spec_file")
	}
	var m map[string]any
	if err := sigsyaml.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		return nil, errors.New("spec is not a YAML or JSON object")
	}
	u := &unstructured.Unstructured{Object: m}
	if u.GetKind() == "" {
		u.SetKind(kind)
	}
	if u.GetKind() != kind {
		return nil, fmt.Errorf("spec is a %s, but kind is %s", u.GetKind(), kind)
	}
	if u.GetAPIVersion() == "" {
		return nil, errors.New("spec has no apiVersion")
	}
	return u, nil
}

func (a *resourceArgs) patchBytes() ([]byte, error) {
	switch p := a.Patch.(type) {
	case nil:
		return nil, errors.New("patch needs a patch")
	case string:
		var m map[string]any
		if err := sigsyaml.Unmarshal([]byte(p), &m); err != nil || len(m) == 0 {
			return nil, errors.New("patch is not a YAML or JSON object")
		}
		return json.Marshal(m)
	default:
		return json.Marshal(p)
	}
}
