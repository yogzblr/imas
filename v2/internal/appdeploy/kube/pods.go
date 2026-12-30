package kube

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/httpstream"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/remotecommand"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

type logsArgs struct {
	Kubeconfig     string   `json:"kubeconfig"`
	Pod            string   `json:"pod"`
	LabelSelector  string   `json:"label_selector"`
	Namespace      string   `json:"namespace"`
	Container      string   `json:"container"`
	TailLines      *num     `json:"tail_lines"`
	SinceSeconds   *num     `json:"since_seconds"`
	Previous       flag     `json:"previous"`
	Timestamps     flag     `json:"timestamps"`
	FailOnPatterns []string `json:"fail_on_patterns"`
}

type execArgs struct {
	Kubeconfig    string `json:"kubeconfig"`
	Pod           string `json:"pod"`
	LabelSelector string `json:"label_selector"`
	Namespace     string `json:"namespace"`
	Container     string `json:"container"`
	// Command is a list, or one string that runs with sh -c.
	Command any    `json:"command"`
	Stdin   string `json:"stdin"`
}

func init() {
	register(act{name: "kube-logs", proto: &logsArgs{}, required: []string{"kubeconfig"}, run: runLogs}, "kube-logs")
	register(act{name: "kube-exec", proto: &execArgs{}, required: []string{"kubeconfig", "command"}, run: runExec}, "kube-exec")
}

// pickPod returns the named pod, or the first running pod that matches the
// label selector, ready ones first.
func pickPod(ctx context.Context, c *cluster, ns, name, selector string) (string, error) {
	switch {
	case name != "" && selector != "":
		return "", errors.New("give pod or label_selector, not both")
	case name != "":
		return name, nil
	case selector == "":
		return "", errors.New("pod or label_selector is required")
	}
	l, err := c.cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		return "", fmt.Errorf("pods: %s", apiMessage(err))
	}
	var ready, running []string
	for _, p := range l.Items {
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning {
			continue
		}
		running = append(running, p.Name)
		for _, cond := range p.Status.Conditions {
			if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
				ready = append(ready, p.Name)
			}
		}
	}
	slices.Sort(ready)
	slices.Sort(running)
	switch {
	case len(ready) > 0:
		return ready[0], nil
	case len(running) > 0:
		return running[0], nil
	}
	return "", fmt.Errorf("no running pod matches %q in namespace %s", selector, ns)
}

func runLogs(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	var a logsArgs
	if err := decode(with, &a); err != nil {
		return registry.Output{}, err
	}
	var pats []*regexp.Regexp
	for _, p := range a.FailOnPatterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return registry.Output{}, fmt.Errorf("fail_on_patterns: %q is not a valid pattern", p)
		}
		pats = append(pats, re)
	}
	c, err := connect(env, a.Kubeconfig)
	if err != nil {
		return registry.Output{}, err
	}
	ns := nsOr(a.Namespace)
	pod, err := pickPod(ctx, c, ns, a.Pod, a.LabelSelector)
	if err != nil {
		return registry.Output{}, err
	}
	opts := &corev1.PodLogOptions{Container: a.Container, Previous: bool(a.Previous), Timestamps: bool(a.Timestamps)}
	if a.TailLines != nil {
		n := int64(*a.TailLines)
		opts.TailLines = &n
	}
	if a.SinceSeconds != nil {
		n := int64(*a.SinceSeconds)
		opts.SinceSeconds = &n
	}
	stream, err := c.cs.CoreV1().Pods(ns).GetLogs(pod, opts).Stream(ctx)
	if err != nil {
		return registry.Output{}, fmt.Errorf("pod %s/%s: %s", ns, pod, apiMessage(err))
	}
	defer stream.Close()
	data, err := io.ReadAll(io.LimitReader(stream, maxOutput+1))
	if err != nil {
		return registry.Output{}, fmt.Errorf("pod %s/%s: logs could not be read", ns, pod)
	}
	text := capOutput(env.Mask, string(data))
	for _, re := range pats {
		if re.MatchString(text) {
			// The matching line is not quoted: it may hold a secret.
			return registry.Output{Stdout: text}, fmt.Errorf("pod %s/%s: the logs match fail pattern %q", ns, pod, re.String())
		}
	}
	return registry.Output{Stdout: text}, nil
}

// execFn runs a command in a pod. Tests replace it.
var execFn = realExec

func realExec(ctx context.Context, c *cluster, ns, pod string, opts *corev1.PodExecOptions, stdin io.Reader, stdout, stderr io.Writer) error {
	req := c.cs.CoreV1().RESTClient().Post().Resource("pods").Name(pod).Namespace(ns).SubResource("exec").
		VersionedParams(opts, scheme.ParameterCodec)
	ws, err := remotecommand.NewWebSocketExecutor(c.cfg, "GET", req.URL().String())
	if err != nil {
		return err
	}
	sp, err := remotecommand.NewSPDYExecutor(c.cfg, "POST", req.URL())
	if err != nil {
		return err
	}
	ex, err := remotecommand.NewFallbackExecutor(ws, sp, httpstream.IsUpgradeFailure)
	if err != nil {
		return err
	}
	return ex.StreamWithContext(ctx, remotecommand.StreamOptions{Stdin: stdin, Stdout: stdout, Stderr: stderr})
}

// capWriter keeps the first n bytes and drops the rest.
type capWriter struct {
	buf       bytes.Buffer
	n         int
	truncated bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.n - w.buf.Len(); room < len(p) {
		w.truncated = true
		if room > 0 {
			w.buf.Write(p[:room])
		}
	} else {
		w.buf.Write(p)
	}
	return len(p), nil
}

func (a *execArgs) argv() ([]string, error) {
	switch v := a.Command.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil, errors.New("command is empty")
		}
		return []string{"sh", "-c", v}, nil
	case []any:
		var out []string
		for _, x := range v {
			s, ok := x.(string)
			if !ok {
				return nil, errors.New("command holds a value that is not text")
			}
			out = append(out, s)
		}
		if len(out) == 0 {
			return nil, errors.New("command is empty")
		}
		return out, nil
	}
	return nil, errors.New("command must be a list of strings or one string")
}

func runExec(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	var a execArgs
	if err := decode(with, &a); err != nil {
		return registry.Output{}, err
	}
	argv, err := a.argv()
	if err != nil {
		return registry.Output{}, err
	}
	if a.Stdin != "" {
		env.Mask.Add(a.Stdin)
	}
	c, err := connect(env, a.Kubeconfig)
	if err != nil {
		return registry.Output{}, err
	}
	ns := nsOr(a.Namespace)
	pod, err := pickPod(ctx, c, ns, a.Pod, a.LabelSelector)
	if err != nil {
		return registry.Output{}, err
	}
	opts := &corev1.PodExecOptions{Container: a.Container, Command: argv, Stdin: a.Stdin != "", Stdout: true, Stderr: true}
	var stdin io.Reader
	if a.Stdin != "" {
		stdin = strings.NewReader(a.Stdin)
	}
	out, errw := &capWriter{n: maxOutput}, &capWriter{n: 8192}
	err = execFn(ctx, c, ns, pod, opts, stdin, out, errw)
	res := registry.Output{Stdout: out.buf.String()}
	if out.truncated {
		res.Stdout = env.Mask.TrimCut(res.Stdout) + "\n[truncated]"
	}
	if err != nil {
		detail := apiMessage(err)
		var ce interface{ ExitStatus() int }
		if errors.As(err, &ce) {
			detail = fmt.Sprintf("the command exited with status %d", ce.ExitStatus())
		}
		stderr := errw.buf.String()
		if errw.truncated {
			stderr = env.Mask.TrimCut(stderr)
		}
		if s := strings.TrimSpace(env.Mask.String(stderr)); s != "" {
			detail += ": " + s
		}
		return res, fmt.Errorf("pod %s/%s: %s", ns, pod, detail)
	}
	return res, nil
}
