package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

type scaleArgs struct {
	Kubeconfig string `json:"kubeconfig"`
	Name       string `json:"name"`
	Replicas   *num   `json:"replicas"`
	Namespace  string `json:"namespace"`
	Kind       string `json:"kind"`
}

type rolloutArgs struct {
	Kubeconfig string `json:"kubeconfig"`
	Name       string `json:"name"`
	Namespace  string `json:"namespace"`
	Action     string `json:"action"`
	Timeout    string `json:"timeout"`
	// Kind is an extension: deployment (the default), statefulset or
	// daemonset. See docs/contract-E.md.
	Kind string `json:"kind"`
}

type podRestartArgs struct {
	Kubeconfig string `json:"kubeconfig"`
	Pod        string `json:"pod"`
	Namespace  string `json:"namespace"`
}

func init() {
	register(act{name: "kube-scale", proto: &scaleArgs{}, required: []string{"kubeconfig", "name", "replicas"}, run: runScale}, "kube-scale")
	register(act{name: "kube-rollout", proto: &rolloutArgs{}, required: []string{"kubeconfig", "name"}, run: runRollout}, "kube-rollout")
	register(act{name: "kube-pod-restart", proto: &podRestartArgs{}, required: []string{"kubeconfig", "pod"}, run: runPodRestart}, "kube-pod-restart")
}

func nsOr(ns string) string {
	if ns == "" {
		return "default"
	}
	return ns
}

func runScale(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	var a scaleArgs
	if err := decode(with, &a); err != nil {
		return registry.Output{}, err
	}
	if a.Replicas == nil || *a.Replicas < 0 {
		return registry.Output{}, errors.New("replicas must be 0 or more")
	}
	kind := strings.ToLower(a.Kind)
	if kind == "" {
		kind = "deployment"
	}
	if kind != "deployment" && kind != "statefulset" {
		return registry.Output{}, fmt.Errorf("kind %q is not deployment or statefulset", a.Kind)
	}
	c, err := connect(env, a.Kubeconfig)
	if err != nil {
		return registry.Output{}, err
	}
	ns := nsOr(a.Namespace)
	apps := c.cs.AppsV1()
	var get func() (*scaleView, error)
	var set func(int32) error
	switch kind {
	case "deployment":
		get = func() (*scaleView, error) {
			s, err := apps.Deployments(ns).GetScale(ctx, a.Name, metav1.GetOptions{})
			if err != nil {
				return nil, err
			}
			return &scaleView{s.Spec.Replicas, s.Status.Replicas}, nil
		}
		set = func(n int32) error {
			s, err := apps.Deployments(ns).GetScale(ctx, a.Name, metav1.GetOptions{})
			if err != nil {
				return err
			}
			s.Spec.Replicas = n
			_, err = apps.Deployments(ns).UpdateScale(ctx, a.Name, s, metav1.UpdateOptions{})
			return err
		}
	default:
		get = func() (*scaleView, error) {
			s, err := apps.StatefulSets(ns).GetScale(ctx, a.Name, metav1.GetOptions{})
			if err != nil {
				return nil, err
			}
			return &scaleView{s.Spec.Replicas, s.Status.Replicas}, nil
		}
		set = func(n int32) error {
			s, err := apps.StatefulSets(ns).GetScale(ctx, a.Name, metav1.GetOptions{})
			if err != nil {
				return err
			}
			s.Spec.Replicas = n
			_, err = apps.StatefulSets(ns).UpdateScale(ctx, a.Name, s, metav1.UpdateOptions{})
			return err
		}
	}
	prev, err := get()
	if err != nil {
		return registry.Output{}, fmt.Errorf("%s %s/%s: %s", kind, ns, a.Name, apiMessage(err))
	}
	if err := set(int32(*a.Replicas)); err != nil {
		return registry.Output{}, fmt.Errorf("%s %s/%s: %s", kind, ns, a.Name, apiMessage(err))
	}
	b, _ := json.Marshal(map[string]any{"kind": kind, "name": a.Name, "namespace": ns, "previous": prev.spec, "replicas": int64(*a.Replicas)})
	return registry.Output{Stdout: string(b)}, nil
}

type scaleView struct{ spec, status int32 }

func runPodRestart(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	var a podRestartArgs
	if err := decode(with, &a); err != nil {
		return registry.Output{}, err
	}
	c, err := connect(env, a.Kubeconfig)
	if err != nil {
		return registry.Output{}, err
	}
	ns := nsOr(a.Namespace)
	pods := c.cs.CoreV1().Pods(ns)
	pod, err := pods.Get(ctx, a.Pod, metav1.GetOptions{})
	if err != nil {
		return registry.Output{}, fmt.Errorf("pod %s/%s: %s", ns, a.Pod, apiMessage(err))
	}
	// A pod with no controller would not come back.
	if len(pod.OwnerReferences) == 0 {
		return registry.Output{}, fmt.Errorf("pod %s/%s has no controller, so deleting it would not restart it", ns, a.Pod)
	}
	uid := pod.UID
	if err := pods.Delete(ctx, a.Pod, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}}); err != nil {
		return registry.Output{}, fmt.Errorf("pod %s/%s: %s", ns, a.Pod, apiMessage(err))
	}
	b, _ := json.Marshal(map[string]any{"pod": a.Pod, "namespace": ns, "deleted": true})
	return registry.Output{Stdout: string(b)}, nil
}

func runRollout(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	var a rolloutArgs
	if err := decode(with, &a); err != nil {
		return registry.Output{}, err
	}
	action := a.Action
	if action == "" {
		action = "restart"
	}
	if !contains([]string{"status", "restart", "pause", "resume", "undo"}, action) {
		return registry.Output{}, fmt.Errorf("action %q is not status, restart, pause, resume or undo", a.Action)
	}
	kind := strings.ToLower(a.Kind)
	if kind == "" {
		kind = "deployment"
	}
	if !contains([]string{"deployment", "statefulset", "daemonset"}, kind) {
		return registry.Output{}, fmt.Errorf("kind %q is not deployment, statefulset or daemonset", a.Kind)
	}
	if (action == "pause" || action == "resume" || action == "undo") && kind != "deployment" {
		return registry.Output{}, fmt.Errorf("%s works on deployments only", action)
	}
	timeout, err := parseDuration(a.Timeout, 300*time.Second)
	if err != nil {
		return registry.Output{}, err
	}
	c, err := connect(env, a.Kubeconfig)
	if err != nil {
		return registry.Output{}, err
	}
	ns := nsOr(a.Namespace)
	r := rollout{ctx: ctx, c: c, ns: ns, name: a.Name, kind: kind}
	var msg string
	switch action {
	case "status":
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		r.ctx = ctx
		msg, err = r.waitStatus()
	case "restart":
		err = r.restart()
		msg = "restarted"
	case "pause", "resume":
		err = r.pause(action == "pause")
		msg = action + "d"
	case "undo":
		msg, err = r.undo()
	}
	if err != nil {
		return registry.Output{}, fmt.Errorf("%s %s/%s: %s", kind, ns, a.Name, apiMessage(err))
	}
	b, _ := json.Marshal(map[string]any{"kind": kind, "name": a.Name, "namespace": ns, "action": action, "message": msg})
	return registry.Output{Stdout: string(b)}, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

type rollout struct {
	ctx            context.Context
	c              *cluster
	ns, name, kind string
}

func (r rollout) patch(pt types.PatchType, data string) error {
	apps := r.c.cs.AppsV1()
	var err error
	switch r.kind {
	case "deployment":
		_, err = apps.Deployments(r.ns).Patch(r.ctx, r.name, pt, []byte(data), metav1.PatchOptions{})
	case "statefulset":
		_, err = apps.StatefulSets(r.ns).Patch(r.ctx, r.name, pt, []byte(data), metav1.PatchOptions{})
	case "daemonset":
		_, err = apps.DaemonSets(r.ns).Patch(r.ctx, r.name, pt, []byte(data), metav1.PatchOptions{})
	}
	return err
}

func (r rollout) restart() error {
	stamp := time.Now().UTC().Format(time.RFC3339)
	return r.patch(types.StrategicMergePatchType,
		fmt.Sprintf(`{"spec":{"template":{"metadata":{"annotations":{"kubectl.kubernetes.io/restartedAt":%q}}}}}`, stamp))
}

func (r rollout) pause(p bool) error {
	return r.patch(types.StrategicMergePatchType, fmt.Sprintf(`{"spec":{"paused":%t}}`, p))
}

// waitStatus waits until the rollout is complete, in the way of
// `kubectl rollout status`.
func (r rollout) waitStatus() (string, error) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	last := ""
	for {
		done, msg, err := r.status()
		if err != nil {
			return "", err
		}
		if done {
			return msg, nil
		}
		last = msg
		select {
		case <-r.ctx.Done():
			return "", fmt.Errorf("rollout did not finish: %s", last)
		case <-tick.C:
		}
	}
}

func (r rollout) status() (bool, string, error) {
	apps := r.c.cs.AppsV1()
	switch r.kind {
	case "deployment":
		d, err := apps.Deployments(r.ns).Get(r.ctx, r.name, metav1.GetOptions{})
		if err != nil {
			return false, "", err
		}
		return deploymentStatus(d)
	case "statefulset":
		s, err := apps.StatefulSets(r.ns).Get(r.ctx, r.name, metav1.GetOptions{})
		if err != nil {
			return false, "", err
		}
		want := int32(1)
		if s.Spec.Replicas != nil {
			want = *s.Spec.Replicas
		}
		if s.Generation > s.Status.ObservedGeneration {
			return false, "waiting for the spec to be observed", nil
		}
		if s.Status.UpdatedReplicas < want || s.Status.ReadyReplicas < want ||
			(s.Status.CurrentRevision != s.Status.UpdateRevision && s.Spec.UpdateStrategy.Type == appsv1.RollingUpdateStatefulSetStrategyType) {
			return false, fmt.Sprintf("%d of %d replicas updated and %d ready", s.Status.UpdatedReplicas, want, s.Status.ReadyReplicas), nil
		}
		return true, "statefulset rolled out", nil
	default:
		d, err := apps.DaemonSets(r.ns).Get(r.ctx, r.name, metav1.GetOptions{})
		if err != nil {
			return false, "", err
		}
		if d.Generation > d.Status.ObservedGeneration {
			return false, "waiting for the spec to be observed", nil
		}
		if d.Status.UpdatedNumberScheduled < d.Status.DesiredNumberScheduled || d.Status.NumberAvailable < d.Status.DesiredNumberScheduled {
			return false, fmt.Sprintf("%d of %d nodes updated and %d available", d.Status.UpdatedNumberScheduled, d.Status.DesiredNumberScheduled, d.Status.NumberAvailable), nil
		}
		return true, "daemonset rolled out", nil
	}
}

func deploymentStatus(d *appsv1.Deployment) (bool, string, error) {
	if d.Generation > d.Status.ObservedGeneration {
		return false, "waiting for the spec to be observed", nil
	}
	for _, c := range d.Status.Conditions {
		if c.Type == appsv1.DeploymentProgressing && c.Reason == "ProgressDeadlineExceeded" {
			return false, "", errors.New("progress deadline exceeded")
		}
	}
	want := int32(1)
	if d.Spec.Replicas != nil {
		want = *d.Spec.Replicas
	}
	switch {
	case d.Status.UpdatedReplicas < want:
		return false, fmt.Sprintf("%d of %d replicas updated", d.Status.UpdatedReplicas, want), nil
	case d.Status.Replicas > d.Status.UpdatedReplicas:
		return false, fmt.Sprintf("%d old replicas pending termination", d.Status.Replicas-d.Status.UpdatedReplicas), nil
	case d.Status.AvailableReplicas < d.Status.UpdatedReplicas:
		return false, fmt.Sprintf("%d of %d updated replicas available", d.Status.AvailableReplicas, d.Status.UpdatedReplicas), nil
	}
	return true, "deployment rolled out", nil
}

// undo returns a deployment to its previous revision, as `kubectl rollout
// undo` does: the pod template of the replica set one revision back.
func (r rollout) undo() (string, error) {
	apps := r.c.cs.AppsV1()
	d, err := apps.Deployments(r.ns).Get(r.ctx, r.name, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	sel, err := metav1.LabelSelectorAsSelector(d.Spec.Selector)
	if err != nil {
		return "", err
	}
	list, err := apps.ReplicaSets(r.ns).List(r.ctx, metav1.ListOptions{LabelSelector: sel.String()})
	if err != nil {
		return "", err
	}
	type rev struct {
		n  int64
		rs appsv1.ReplicaSet
	}
	var revs []rev
	for _, rs := range list.Items {
		if !metav1.IsControlledBy(&rs, d) {
			continue
		}
		n, err := strconv.ParseInt(rs.Annotations["deployment.kubernetes.io/revision"], 10, 64)
		if err != nil {
			continue
		}
		revs = append(revs, rev{n, rs})
	}
	sort.Slice(revs, func(i, j int) bool { return revs[i].n > revs[j].n })
	if len(revs) < 2 {
		return "", errors.New("no previous revision to return to")
	}
	tpl := revs[1].rs.Spec.Template.DeepCopy()
	delete(tpl.Labels, appsv1.DefaultDeploymentUniqueLabelKey)
	patch, err := json.Marshal([]map[string]any{{"op": "replace", "path": "/spec/template", "value": tpl}})
	if err != nil {
		return "", err
	}
	if _, err := apps.Deployments(r.ns).Patch(r.ctx, r.name, types.JSONPatchType, patch, metav1.PatchOptions{}); err != nil {
		return "", err
	}
	return fmt.Sprintf("rolled back to revision %d", revs[1].n), nil
}
