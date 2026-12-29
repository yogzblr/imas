package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/httpstream"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

type portForwardArgs struct {
	Kubeconfig        string `json:"kubeconfig"`
	Pod               string `json:"pod"`
	LabelSelector     string `json:"label_selector"`
	Namespace         string `json:"namespace"`
	Ports             []any  `json:"ports"`
	LocalPort         *num   `json:"local_port"`
	RemotePort        *num   `json:"remote_port"`
	Duration          string `json:"duration"`
	HTTPCheck         string `json:"http_check"`
	HTTPCheckExpected string `json:"http_check_expected"`
}

func init() {
	register(act{name: "kube-port-forward", proto: &portForwardArgs{}, required: []string{"kubeconfig"}, run: runPortForward}, "kube-port-forward")
}

type fwdPort struct {
	Local  int `json:"local"`
	Remote int `json:"remote"`
}

// forwardFn forwards ports on 127.0.0.1 to a pod until ctx ends. It sends the
// ports once they listen. Tests replace it.
var forwardFn = realForward

func realForward(ctx context.Context, c *cluster, ns, pod string, specs []string, ready chan<- []fwdPort) error {
	u := c.cs.CoreV1().RESTClient().Post().Resource("pods").Namespace(ns).Name(pod).SubResource("portforward").URL()
	rt, up, err := spdy.RoundTripperFor(c.cfg)
	if err != nil {
		return err
	}
	spdyDialer := spdy.NewDialer(up, &http.Client{Transport: rt}, http.MethodPost, u)
	wsDialer, err := portforward.NewSPDYOverWebsocketDialer(u, c.cfg)
	if err != nil {
		return err
	}
	dialer := portforward.NewFallbackDialer(wsDialer, spdyDialer, func(err error) bool {
		return httpstream.IsUpgradeFailure(err) || httpstream.IsHTTPSProxyError(err)
	})
	readyc := make(chan struct{})
	pf, err := portforward.NewOnAddressesWithContext(ctx, dialer, []string{"127.0.0.1"}, specs, readyc, io.Discard, io.Discard)
	if err != nil {
		return err
	}
	errc := make(chan error, 1)
	go func() { errc <- pf.ForwardPorts() }()
	select {
	case <-readyc:
		got, err := pf.GetPorts()
		if err != nil {
			return err
		}
		ps := make([]fwdPort, len(got))
		for i, g := range got {
			ps[i] = fwdPort{int(g.Local), int(g.Remote)}
		}
		ready <- ps
	case err := <-errc:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		return nil
	}
}

func (a *portForwardArgs) specs() ([]string, error) {
	var specs []string
	for _, p := range a.Ports {
		var s string
		switch v := p.(type) {
		case string:
			s = v
		case float64:
			s = strconv.Itoa(int(v))
		default:
			return nil, errors.New("ports holds a value that is not a port")
		}
		for _, part := range strings.Split(s, ":") {
			if n, err := strconv.Atoi(part); err != nil || n < 0 || n > 65535 {
				return nil, fmt.Errorf("%q is not a port or local:remote", s)
			}
		}
		specs = append(specs, s)
	}
	switch {
	case a.RemotePort != nil && len(specs) > 0:
		return nil, errors.New("give ports or local_port and remote_port, not both")
	case a.RemotePort != nil:
		local := int64(0)
		if a.LocalPort != nil {
			local = int64(*a.LocalPort)
		}
		specs = []string{fmt.Sprintf("%d:%d", local, int64(*a.RemotePort))}
	case a.LocalPort != nil:
		return nil, errors.New("local_port needs remote_port")
	}
	if len(specs) == 0 {
		return nil, errors.New("ports, or remote_port, is required")
	}
	return specs, nil
}

func expectedStatuses(s string) (map[int]bool, error) {
	if s == "" {
		s = "200,302"
	}
	m := map[int]bool{}
	for _, f := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 100 || n > 599 {
			return nil, fmt.Errorf("http_check_expected: %q is not a status code", f)
		}
		m[n] = true
	}
	return m, nil
}

func runPortForward(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	var a portForwardArgs
	if err := decode(with, &a); err != nil {
		return registry.Output{}, err
	}
	specs, err := a.specs()
	if err != nil {
		return registry.Output{}, err
	}
	dur, err := parseDuration(a.Duration, 60*time.Second)
	if err != nil {
		return registry.Output{}, err
	}
	want, err := expectedStatuses(a.HTTPCheckExpected)
	if err != nil {
		return registry.Output{}, err
	}
	if a.HTTPCheck != "" && !strings.HasPrefix(a.HTTPCheck, "/") {
		return registry.Output{}, errors.New("http_check is a path that starts with /")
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
	fctx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()
	ready := make(chan []fwdPort, 1)
	done := make(chan error, 1)
	go func() { done <- forwardFn(fctx, c, ns, pod, specs, ready) }()
	var ports []fwdPort
	select {
	case ports = <-ready:
	case err := <-done:
		if err == nil {
			err = errors.New("ended before it was ready")
		}
		return registry.Output{}, fmt.Errorf("pod %s/%s: forwarding failed: %s", ns, pod, apiMessage(err))
	case <-fctx.Done():
		return registry.Output{}, fmt.Errorf("pod %s/%s: forwarding was not ready in %s", ns, pod, dur)
	}
	res := map[string]any{"pod": pod, "namespace": ns, "ports": ports}
	if a.HTTPCheck != "" {
		status, err := httpCheck(fctx, ports[0].Local, a.HTTPCheck)
		res["http_status"] = status
		if err == nil && !want[status] {
			err = fmt.Errorf("http check returned status %d", status)
		}
		cancel()
		<-done
		b, _ := json.Marshal(res)
		if err != nil {
			return registry.Output{Stdout: string(b)}, fmt.Errorf("pod %s/%s: %s", ns, pod, urlErr(err))
		}
		return registry.Output{Stdout: string(b)}, nil
	}
	// Without a check the ports stay open for the duration, or until the job
	// ends.
	<-fctx.Done()
	<-done
	b, _ := json.Marshal(res)
	return registry.Output{Stdout: string(b)}, nil
}

func httpCheck(ctx context.Context, port int, path string) (int, error) {
	u := url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	if p, q, ok := strings.Cut(path, "?"); ok {
		u.Path, u.RawQuery = p, q
	} else {
		u.Path = path
	}
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var last error
	// The pod may need a moment to listen.
	for try := 0; try < 10; try++ {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		req, _ := http.NewRequestWithContext(rctx, http.MethodGet, u.String(), nil)
		resp, err := hc.Do(req)
		cancel()
		if err == nil {
			resp.Body.Close()
			return resp.StatusCode, nil
		}
		last = err
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return 0, last
}
