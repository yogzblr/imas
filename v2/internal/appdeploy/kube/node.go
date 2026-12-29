package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/kubectl/pkg/drain"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

type nodeArgs struct {
	Kubeconfig         string `json:"kubeconfig"`
	Action             string `json:"action"`
	Name               string `json:"name"`
	Patch              any    `json:"patch"`
	Force              flag   `json:"force"`
	IgnoreDaemonsets   *flag  `json:"ignore_daemonsets"`
	DeleteEmptyDirData flag   `json:"delete_emptydir_data"`
	GracePeriod        *num   `json:"grace_period"`
}

func init() {
	register(act{name: "kube-node", proto: &nodeArgs{}, required: []string{"kubeconfig", "action"}, run: runNode}, "kube-node")
}

func runNode(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	var a nodeArgs
	if err := decode(with, &a); err != nil {
		return registry.Output{}, err
	}
	if !contains([]string{"list", "cordon", "uncordon", "drain", "patch"}, a.Action) {
		return registry.Output{}, fmt.Errorf("action %q is not list, cordon, uncordon, drain or patch", a.Action)
	}
	if a.Action != "list" && a.Name == "" {
		return registry.Output{}, fmt.Errorf("%s needs a name", a.Action)
	}
	var patch []byte
	if a.Action == "patch" {
		switch p := a.Patch.(type) {
		case nil:
			return registry.Output{}, errors.New("patch needs a patch")
		case string:
			var m map[string]any
			if err := sigsyaml.Unmarshal([]byte(p), &m); err != nil || len(m) == 0 {
				return registry.Output{}, errors.New("patch is not a YAML or JSON object")
			}
			patch, _ = json.Marshal(m)
		default:
			patch, _ = json.Marshal(p)
		}
	}
	c, err := connect(env, a.Kubeconfig)
	if err != nil {
		return registry.Output{}, err
	}
	nodes := c.cs.CoreV1().Nodes()
	var res any
	switch a.Action {
	case "list":
		l, err := nodes.List(ctx, metav1.ListOptions{})
		if err != nil {
			return registry.Output{}, fmt.Errorf("nodes: %s", apiMessage(err))
		}
		out := make([]map[string]any, 0, len(l.Items))
		for _, n := range l.Items {
			out = append(out, map[string]any{
				"name": n.Name, "ready": nodeReady(&n), "unschedulable": n.Spec.Unschedulable,
				"labels": n.Labels, "kubelet_version": n.Status.NodeInfo.KubeletVersion,
			})
		}
		res = map[string]any{"nodes": out}
	case "cordon", "uncordon":
		if err := cordon(ctx, c, a.Name, a.Action == "cordon", &drain.Helper{}); err != nil {
			return registry.Output{}, err
		}
		res = map[string]any{"name": a.Name, "unschedulable": a.Action == "cordon"}
	case "patch":
		if _, err := nodes.Patch(ctx, a.Name, types.StrategicMergePatchType, patch, metav1.PatchOptions{FieldManager: "appdeploy"}); err != nil {
			return registry.Output{}, fmt.Errorf("node %s: %s", a.Name, apiMessage(err))
		}
		res = map[string]any{"name": a.Name, "patched": true}
	case "drain":
		var log bytes.Buffer
		h := &drain.Helper{
			Ctx:                 ctx,
			Client:              c.cs,
			Force:               bool(a.Force),
			IgnoreAllDaemonSets: a.IgnoreDaemonsets == nil || bool(*a.IgnoreDaemonsets),
			DeleteEmptyDirData:  bool(a.DeleteEmptyDirData),
			GracePeriodSeconds:  30,
			Timeout:             10 * time.Minute,
			Out:                 &log,
			ErrOut:              &log,
		}
		if a.GracePeriod != nil {
			h.GracePeriodSeconds = int(*a.GracePeriod)
		}
		if err := cordon(ctx, c, a.Name, true, h); err != nil {
			return registry.Output{}, err
		}
		if err := drain.RunNodeDrain(h, a.Name); err != nil {
			return registry.Output{}, fmt.Errorf("node %s: drain failed: %s", a.Name, err)
		}
		res = map[string]any{"name": a.Name, "drained": true}
	}
	b, _ := json.Marshal(res)
	return registry.Output{Stdout: string(b)}, nil
}

func cordon(ctx context.Context, c *cluster, name string, desired bool, h *drain.Helper) error {
	n, err := c.cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("node %s: %s", name, apiMessage(err))
	}
	h.Ctx, h.Client = ctx, c.cs
	if err := drain.RunCordonOrUncordon(h, n, desired); err != nil {
		return fmt.Errorf("node %s: %s", name, apiMessage(err))
	}
	return nil
}

func nodeReady(n *corev1.Node) bool {
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}
