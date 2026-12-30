package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

type applyArgs struct {
	Kubeconfig   string   `json:"kubeconfig"`
	Manifests    []string `json:"manifests"`
	Namespace    string   `json:"namespace"`
	ServerSide   *flag    `json:"server_side"`
	FieldManager string   `json:"field_manager"`
}

// manifestTransport is nil, which means the default transport and the system
// roots. Tests set another one.
var manifestTransport http.RoundTripper

// maxRedirects bounds how far a download is redirected.
const maxRedirects = 5

// httpsClient follows a few redirects, only to https, and does not pass on the
// address it came from, whose query may hold a token.
func httpsClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: manifestTransport, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" {
			return errors.New("redirect to a non-https URL")
		}
		if len(via) > maxRedirects {
			return errors.New("too many redirects")
		}
		r.Header.Del("Referer")
		return nil
	}}
}

// maxManifest caps one manifest file or download.
const maxManifest = 10 << 20

func init() {
	register(planned{
		act:  act{name: "kube-apply", proto: &applyArgs{}, required: []string{"kubeconfig", "manifests"}, run: runApply},
		plan: planApply,
	}, "kube-apply")
}

func (a *applyArgs) manager() string {
	if a.FieldManager == "" {
		return "appdeploy"
	}
	return a.FieldManager
}

func (a *applyArgs) serverSide() bool { return a.ServerSide == nil || bool(*a.ServerSide) }

func prepareApply(ctx context.Context, env registry.Env, with map[string]any) (*applyArgs, *cluster, []*unstructured.Unstructured, error) {
	var a applyArgs
	if err := decode(with, &a); err != nil {
		return nil, nil, nil, err
	}
	if len(a.Manifests) == 0 {
		return nil, nil, nil, errors.New("manifests is empty")
	}
	var objs []*unstructured.Unstructured
	for _, src := range a.Manifests {
		data, err := readManifest(ctx, env, src)
		if err != nil {
			return nil, nil, nil, err
		}
		list, err := parseManifests(data)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%s: %w", sourceName(src), err)
		}
		objs = append(objs, list...)
	}
	if len(objs) == 0 {
		return nil, nil, nil, errors.New("the manifests hold no objects")
	}
	c, err := connect(env, a.Kubeconfig)
	if err != nil {
		return nil, nil, nil, err
	}
	return &a, c, objs, nil
}

func sourceName(src string) string {
	if u, err := url.Parse(src); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Scheme + "://" + u.Host + u.Path // no query: it may hold a token
	}
	return src
}

// readManifest returns a file from the bundle or an HTTPS download.
func readManifest(ctx context.Context, env registry.Env, src string) ([]byte, error) {
	if u, err := url.Parse(src); err == nil && u.Scheme != "" && len(u.Scheme) > 1 {
		if u.Scheme != "https" {
			return nil, fmt.Errorf("%s: only https URLs are allowed", sourceName(src))
		}
		env.Mask.Add(u.RawQuery, u.User.String())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
		if err != nil {
			return nil, fmt.Errorf("%s: bad URL", sourceName(src))
		}
		resp, err := httpsClient(2 * time.Minute).Do(req)
		if err != nil {
			return nil, fmt.Errorf("%s: download failed: %s", sourceName(src), env.Mask.String(urlErr(err)))
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: download returned status %d", sourceName(src), resp.StatusCode)
		}
		return readCapped(resp.Body, sourceName(src))
	}
	p, err := within(env.ManifestDir, src)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", src, err)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("%s: cannot be read", src)
	}
	defer f.Close()
	return readCapped(f, src)
}

func urlErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error() // without the URL
	}
	return err.Error()
}

func readCapped(r io.Reader, name string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxManifest+1))
	if err != nil {
		return nil, fmt.Errorf("%s: read failed", name)
	}
	if len(data) > maxManifest {
		return nil, fmt.Errorf("%s: larger than %d bytes", name, maxManifest)
	}
	return data, nil
}

// parseManifests reads every document of a YAML or JSON stream. A List is
// flattened. Empty documents are skipped.
func parseManifests(data []byte) ([]*unstructured.Unstructured, error) {
	dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	var out []*unstructured.Unstructured
	for i := 1; ; i++ {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, fmt.Errorf("document %d is not valid YAML", i)
		}
		if len(m) == 0 {
			continue
		}
		u := &unstructured.Unstructured{Object: m}
		if u.IsList() {
			if err := u.EachListItem(func(o runtime.Object) error {
				item := o.(*unstructured.Unstructured)
				if err := checkObject(item); err != nil {
					return fmt.Errorf("document %d: %w", i, err)
				}
				out = append(out, item)
				return nil
			}); err != nil {
				return nil, err
			}
			continue
		}
		if err := checkObject(u); err != nil {
			return nil, fmt.Errorf("document %d: %w", i, err)
		}
		out = append(out, u)
	}
}

func checkObject(u *unstructured.Unstructured) error {
	switch {
	case u.GetAPIVersion() == "":
		return errors.New("apiVersion is missing")
	case u.GetKind() == "":
		return errors.New("kind is missing")
	case u.GetName() == "":
		return fmt.Errorf("%s has no metadata.name", u.GetKind())
	}
	return nil
}

// order puts namespaces and CRDs first, so what needs them can follow. The
// rest keep their order.
func order(objs []*unstructured.Unstructured) {
	rank := func(u *unstructured.Unstructured) int {
		switch u.GetKind() {
		case "Namespace":
			return 0
		case "CustomResourceDefinition":
			return 1
		}
		return 2
	}
	slices.SortStableFunc(objs, func(a, b *unstructured.Unstructured) int { return rank(a) - rank(b) })
}

// resource finds the REST mapping of an object and fills in its namespace.
func (c *cluster) resource(u *unstructured.Unstructured, defNS string) (dynamic.ResourceInterface, error) {
	gvk := u.GroupVersionKind()
	m, err := c.mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
	if meta.IsNoMatchError(err) {
		// A CRD applied a moment ago may not be known yet.
		if r, ok := c.mapper.(meta.ResettableRESTMapper); ok {
			r.Reset()
			m, err = c.mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%s %s: no such resource type on the cluster", gvk.Kind, u.GetName())
	}
	if m.Scope.Name() == meta.RESTScopeNameNamespace {
		ns := u.GetNamespace()
		switch {
		case ns == "" && defNS != "":
			ns = defNS
		case ns == "":
			ns = "default"
		case defNS != "" && ns != defNS:
			return nil, fmt.Errorf("%s %s is in namespace %q, but namespace is %q", gvk.Kind, u.GetName(), ns, defNS)
		}
		u.SetNamespace(ns)
		return c.dyn.Resource(m.Resource).Namespace(ns), nil
	}
	u.SetNamespace("")
	return c.dyn.Resource(m.Resource), nil
}

func label(u *unstructured.Unstructured) string {
	if u.GetNamespace() != "" {
		return u.GetKind() + "/" + u.GetNamespace() + "/" + u.GetName()
	}
	return u.GetKind() + "/" + u.GetName()
}

// applyOne creates or updates one object. With dry set, the server checks and
// returns the result but stores nothing.
func (a *applyArgs) applyOne(ctx context.Context, ri dynamic.ResourceInterface, u *unstructured.Unstructured, dry bool) (*unstructured.Unstructured, error) {
	var dryRun []string
	if dry {
		dryRun = []string{metav1.DryRunAll}
	}
	if a.serverSide() {
		obj := u.DeepCopy()
		obj.SetManagedFields(nil)
		obj.SetResourceVersion("")
		return ri.Apply(ctx, obj.GetName(), obj, metav1.ApplyOptions{FieldManager: a.manager(), Force: true, DryRun: dryRun})
	}
	live, err := ri.Get(ctx, u.GetName(), metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return ri.Create(ctx, u, metav1.CreateOptions{FieldManager: a.manager(), DryRun: dryRun})
	case err != nil:
		return nil, err
	}
	obj := u.DeepCopy()
	obj.SetResourceVersion(live.GetResourceVersion())
	return ri.Update(ctx, obj, metav1.UpdateOptions{FieldManager: a.manager(), DryRun: dryRun})
}

type applied struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	Result    string `json:"result"`
}

func runApply(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	a, c, objs, err := prepareApply(ctx, env, with)
	if err != nil {
		return registry.Output{}, err
	}
	order(objs)
	results := []applied{}
	for _, u := range objs {
		if err := ctx.Err(); err != nil {
			return registry.Output{}, err
		}
		ri, err := c.resource(u, a.Namespace)
		if err != nil {
			return registry.Output{}, err
		}
		before, err := ri.Get(ctx, u.GetName(), metav1.GetOptions{})
		existed := err == nil
		if err != nil && !apierrors.IsNotFound(err) {
			return registry.Output{}, fmt.Errorf("%s: %s", label(u), apiMessage(err))
		}
		after, err := a.applyOne(ctx, ri, u, false)
		if err != nil {
			return registry.Output{}, fmt.Errorf("%s: %s", label(u), apiMessage(err))
		}
		res := "configured"
		switch {
		case !existed:
			res = "created"
		case before.GetResourceVersion() == after.GetResourceVersion():
			res = "unchanged"
		}
		results = append(results, applied{u.GetKind(), u.GetName(), u.GetNamespace(), res})
	}
	b, _ := json.Marshal(results)
	return registry.Output{Stdout: string(b)}, nil
}

// apiMessage is an API error's message, which does not hold request bodies.
func apiMessage(err error) string {
	if s, ok := err.(apierrors.APIStatus); ok {
		st := s.Status()
		if st.Message != "" {
			return st.Message
		}
		return string(st.Reason)
	}
	return urlErr(err)
}

func planApply(ctx context.Context, env registry.Env, with map[string]any) (string, error) {
	a, c, objs, err := prepareApply(ctx, env, with)
	if err != nil {
		// A cluster that cannot be reached is a note; a bad manifest is not.
		return "", err
	}
	order(objs)
	if err := reachable(ctx, c); err != nil {
		var sb strings.Builder
		fmt.Fprintf(&sb, "cluster not reachable (%s): no diff for %d objects\n", env.Mask.String(err.Error()), len(objs))
		for _, u := range objs {
			fmt.Fprintf(&sb, "  would apply %s\n", label(u))
		}
		return sb.String(), nil
	}
	var sb strings.Builder
	for _, u := range objs {
		ri, err := c.resource(u, a.Namespace)
		if err != nil {
			fmt.Fprintf(&sb, "%s: not diffed: %s\n", label(u), err)
			continue
		}
		live, err := ri.Get(ctx, u.GetName(), metav1.GetOptions{})
		if err != nil && !apierrors.IsNotFound(err) {
			fmt.Fprintf(&sb, "%s: not diffed: %s\n", label(u), apiMessage(err))
			continue
		}
		if apierrors.IsNotFound(err) {
			live = nil
		}
		result, err := a.applyOne(ctx, ri, u, true)
		if err != nil && live == nil && namespaceMissing(err, u.GetNamespace()) {
			// The server cannot dry-run into a namespace that an earlier step
			// or manifest has yet to create. Show the manifest as written.
			fmt.Fprintf(&sb, "%s: would be created (namespace %s does not exist yet, so the server has not checked it)\n%s",
				label(u), u.GetNamespace(), lineDiff(label(u)+" (live)", label(u)+" (as written)", "", renderObject(u)))
			continue
		}
		if err != nil {
			fmt.Fprintf(&sb, "%s: dry run failed: %s\n", label(u), apiMessage(err))
			continue
		}
		before := ""
		if live != nil {
			before = renderObject(live)
		}
		d := lineDiff(label(u)+" (live)", label(u)+" (after apply)", before, renderObject(result))
		switch {
		case live == nil:
			fmt.Fprintf(&sb, "%s: would be created\n%s", label(u), d)
		case d == "":
			fmt.Fprintf(&sb, "%s: no change\n", label(u))
		default:
			fmt.Fprintf(&sb, "%s: would change\n%s", label(u), d)
		}
	}
	return sb.String(), nil
}

// namespaceMissing reports whether err says that the namespace ns is not there.
func namespaceMissing(err error, ns string) bool {
	var st apierrors.APIStatus
	if ns == "" || !apierrors.IsNotFound(err) || !errors.As(err, &st) {
		return false
	}
	d := st.Status().Details
	return d != nil && d.Kind == "namespaces" && d.Name == ns
}

// reachable asks the API server for its version.
func reachable(ctx context.Context, c *cluster) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	rc := c.cs.Discovery().RESTClient()
	if rc == nil || reflect.ValueOf(rc).IsNil() {
		return nil // a fake cluster
	}
	_, err := rc.Get().AbsPath("/version").DoRaw(ctx)
	return err
}

// renderObject is the YAML of an object without the fields the server fills
// in, and with Secret data hidden.
func renderObject(u *unstructured.Unstructured) string {
	o := u.DeepCopy()
	for _, f := range [][]string{
		{"metadata", "managedFields"}, {"metadata", "resourceVersion"}, {"metadata", "uid"},
		{"metadata", "generation"}, {"metadata", "creationTimestamp"}, {"metadata", "selfLink"},
		{"status"},
	} {
		unstructured.RemoveNestedField(o.Object, f...)
	}
	maskSecret(o)
	b, err := sigsyaml.Marshal(o.Object)
	if err != nil {
		return "(cannot be shown)\n"
	}
	return string(b)
}

// maskSecret replaces the values of a Secret with ***.
func maskSecret(u *unstructured.Unstructured) {
	if u.GetKind() != "Secret" || u.GroupVersionKind().Group != "" {
		return
	}
	for _, k := range []string{"data", "stringData"} {
		if m, ok, _ := unstructured.NestedMap(u.Object, k); ok {
			for key := range m {
				m[key] = "***"
			}
			_ = unstructured.SetNestedMap(u.Object, m, k)
		}
	}
	// The last-applied annotation holds a full copy.
	if ann := u.GetAnnotations(); ann != nil {
		delete(ann, "kubectl.kubernetes.io/last-applied-configuration")
		u.SetAnnotations(ann)
	}
}
