package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

type namespaceArgs struct {
	Kubeconfig  string            `json:"kubeconfig"`
	Name        string            `json:"name"`
	Action      string            `json:"action"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
}

func init() {
	register(act{name: "kube-namespace", proto: &namespaceArgs{}, required: []string{"kubeconfig", "name", "action"}, run: runNamespace}, "kube-namespace")
}

// protectedNamespace is one that this action never deletes.
func protectedNamespace(name string) bool {
	return name == "default" || strings.HasPrefix(name, "kube-")
}

func runNamespace(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	var a namespaceArgs
	if err := decode(with, &a); err != nil {
		return registry.Output{}, err
	}
	if a.Name == "" {
		return registry.Output{}, errors.New("name is empty")
	}
	if a.Action != "create" && a.Action != "delete" {
		return registry.Output{}, fmt.Errorf("action %q is not create or delete", a.Action)
	}
	// Refuse before connecting: nothing about the cluster can change this.
	if a.Action == "delete" && protectedNamespace(a.Name) {
		return registry.Output{}, fmt.Errorf("namespace %q is protected and is never deleted", a.Name)
	}
	c, err := connect(env, a.Kubeconfig)
	if err != nil {
		return registry.Output{}, err
	}
	nss := c.cs.CoreV1().Namespaces()
	result := ""
	if a.Action == "delete" {
		err := nss.Delete(ctx, a.Name, metav1.DeleteOptions{})
		switch {
		case apierrors.IsNotFound(err):
			result = "absent"
		case err != nil:
			return registry.Output{}, fmt.Errorf("namespace %s: %s", a.Name, apiMessage(err))
		default:
			result = "deleted"
		}
	} else {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: a.Name, Labels: a.Labels, Annotations: a.Annotations}}
		_, err := nss.Create(ctx, ns, metav1.CreateOptions{})
		switch {
		case apierrors.IsAlreadyExists(err):
			result = "exists"
			if len(a.Labels)+len(a.Annotations) > 0 {
				p, _ := json.Marshal(map[string]any{"metadata": map[string]any{"labels": a.Labels, "annotations": a.Annotations}})
				if _, err := nss.Patch(ctx, a.Name, types.MergePatchType, p, metav1.PatchOptions{}); err != nil {
					return registry.Output{}, fmt.Errorf("namespace %s: %s", a.Name, apiMessage(err))
				}
				result = "updated"
			}
		case err != nil:
			return registry.Output{}, fmt.Errorf("namespace %s: %s", a.Name, apiMessage(err))
		default:
			result = "created"
		}
	}
	b, _ := json.Marshal(map[string]string{"name": a.Name, "result": result})
	return registry.Output{Stdout: string(b)}, nil
}
