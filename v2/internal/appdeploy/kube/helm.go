package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"k8s.io/client-go/tools/clientcmd"
	sigsyaml "sigs.k8s.io/yaml"

	"helm.sh/helm/v4/pkg/action"
	chart "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	"helm.sh/helm/v4/pkg/cli"
	"helm.sh/helm/v4/pkg/kube"
	"helm.sh/helm/v4/pkg/registry"
	release "helm.sh/helm/v4/pkg/release/v1"
	"helm.sh/helm/v4/pkg/storage/driver"
	"helm.sh/helm/v4/pkg/strvals"

	reg "github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/jobcrypt"
)

type helmArgs struct {
	Action          string   `json:"action"`
	Kubeconfig      string   `json:"kubeconfig"`
	Release         string   `json:"release"`
	Chart           string   `json:"chart"`
	Version         string   `json:"version"`
	Namespace       string   `json:"namespace"`
	CreateNamespace flag     `json:"create_namespace"`
	Wait            flag     `json:"wait"`
	Timeout         string   `json:"timeout"`
	Values          any      `json:"values"`
	ValuesFiles     []string `json:"values_files"`
	Set             any      `json:"set"`
	// RepoURL is an extension: the https URL of a chart repository, for a
	// chart given by its name. See docs/contract-E.md.
	RepoURL string `json:"repo_url"`
}

func init() {
	register(planned{
		act:  act{name: "helm", proto: &helmArgs{}, required: []string{"kubeconfig", "release"}, run: runHelm},
		plan: planHelm,
	}, "helm")
}

// helmEnv is what the helm library needs. Tests replace helmConnect.
type helmEnv struct {
	cfg      *action.Configuration
	settings *cli.EnvSettings
	reg      *registry.Client
}

var helmConnect = realHelmConnect

// getter serves helm the in-memory kubeconfig, so that no file is written.
type getter struct{ raw *cluster }

var _ genericclioptions.RESTClientGetter = getter{}

func (g getter) ToRESTConfig() (*rest.Config, error) { return rest.CopyConfig(g.raw.cfg), nil }

func (g getter) ToDiscoveryClient() (discovery.CachedDiscoveryInterface, error) {
	dc, err := discovery.NewDiscoveryClientForConfig(g.raw.cfg)
	if err != nil {
		return nil, err
	}
	return memory.NewMemCacheClient(dc), nil
}

func (g getter) ToRESTMapper() (meta.RESTMapper, error) {
	dc, err := g.ToDiscoveryClient()
	if err != nil {
		return nil, err
	}
	return restmapper.NewShortcutExpander(restmapper.NewDeferredDiscoveryRESTMapper(dc), dc, func(string) {}), nil
}

func (g getter) ToRawKubeConfigLoader() clientcmd.ClientConfig {
	return clientcmd.NewDefaultClientConfig(*g.raw.raw, &clientcmd.ConfigOverrides{})
}

func realHelmConnect(env reg.Env, kubeconfig, ns string) (*helmEnv, error) {
	c, err := realConnect(env, kubeconfig)
	if err != nil {
		return nil, err
	}
	// Helm's own settings read HELM_* and KUBECONFIG from the environment;
	// every path it would use is set to the job's directory instead.
	st := cli.New()
	base := env.WorkDir
	if base == "" {
		return nil, errors.New("no work directory")
	}
	st.RepositoryConfig = filepath.Join(base, "helm", "repositories.yaml")
	st.RepositoryCache = filepath.Join(base, "helm", "cache")
	st.RegistryConfig = filepath.Join(base, "helm", "registry.json")
	st.PluginsDirectory = filepath.Join(base, "helm", "plugins")
	st.ContentCache = filepath.Join(base, "helm", "content")
	for _, d := range []string{st.RepositoryCache, st.PluginsDirectory, st.ContentCache} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, errors.New("cannot create the helm work directory")
		}
	}
	rc, err := registry.NewClient(registry.ClientOptCredentialsFile(st.RegistryConfig))
	if err != nil {
		return nil, fmt.Errorf("registry client: %w", err)
	}
	cfg := action.NewConfiguration()
	if err := cfg.Init(getter{c}, ns, "secret"); err != nil {
		return nil, err
	}
	cfg.RegistryClient = rc
	return &helmEnv{cfg: cfg, settings: st, reg: rc}, nil
}

var semverExact = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

type chartRef struct {
	locate  string // what LocateChart is given
	local   bool
	repoURL string
	version string
}

// resolveChart decides where the chart comes from. A chart from a bundle is
// pinned by the bundle; a remote chart needs an exact version or a digest, so
// that the job names one chart.
func (a *helmArgs) resolveChart(env reg.Env) (chartRef, error) {
	if a.Chart == "" {
		return chartRef{}, errors.New("chart is required")
	}
	if strings.HasPrefix(a.Chart, "oci://") {
		if a.RepoURL != "" {
			return chartRef{}, errors.New("repo_url does not go with an oci:// chart")
		}
		if !strings.Contains(a.Chart, "@sha256:") && !semverExact.MatchString(a.Version) {
			return chartRef{}, errors.New("an OCI chart needs an exact version (not a range or tag) or an @sha256: digest")
		}
		return chartRef{locate: a.Chart, version: a.Version}, nil
	}
	if p, err := within(env.ManifestDir, a.Chart); err == nil {
		if _, err := os.Stat(p); err == nil {
			return chartRef{locate: p, local: true}, nil
		}
	}
	if a.RepoURL == "" {
		return chartRef{}, fmt.Errorf("chart %q is not in the bundle; for a chart repository give repo_url, or use an oci:// chart", a.Chart)
	}
	u, err := url.Parse(a.RepoURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return chartRef{}, errors.New("repo_url must be an https URL")
	}
	if strings.Contains(a.Chart, "/") || strings.HasPrefix(a.Chart, "http") {
		return chartRef{}, errors.New("with repo_url, chart is the chart's name in the repository")
	}
	if !semverExact.MatchString(a.Version) {
		return chartRef{}, errors.New("a repository chart needs an exact version")
	}
	return chartRef{locate: a.Chart, repoURL: a.RepoURL, version: a.Version}, nil
}

func (a *helmArgs) valuesMap(env reg.Env) (map[string]any, error) {
	out := map[string]any{}
	for _, f := range a.ValuesFiles {
		p, err := within(env.ManifestDir, f)
		if err != nil {
			return nil, fmt.Errorf("values_files: %w", err)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("values_files: %s cannot be read", f)
		}
		var m map[string]any
		if err := sigsyaml.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("values_files: %s is not a YAML object", f)
		}
		out = mergeMaps(out, m)
	}
	switch v := a.Values.(type) {
	case nil:
	case map[string]any:
		out = mergeMaps(out, v)
	case string:
		var m map[string]any
		if err := sigsyaml.Unmarshal([]byte(v), &m); err != nil {
			return nil, errors.New("values is not a YAML object")
		}
		out = mergeMaps(out, m)
	default:
		return nil, errors.New("values must be an object")
	}
	var sets []string
	switch v := a.Set.(type) {
	case nil:
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			s := fmt.Sprint(v[k])
			s = strings.NewReplacer(`\`, `\\`, `,`, `\,`).Replace(s)
			sets = append(sets, k+"="+s)
		}
	case []any:
		for _, x := range v {
			s, ok := x.(string)
			if !ok {
				return nil, errors.New("set holds a value that is not text")
			}
			sets = append(sets, s)
		}
	case string:
		sets = append(sets, v)
	default:
		return nil, errors.New("set must be an object or a list of name=value")
	}
	for _, s := range sets {
		if err := strvals.ParseInto(s, out); err != nil {
			// The error quotes the text, which may hold a secret.
			return nil, errors.New("set: not a valid name=value")
		}
	}
	return out, nil
}

// mergeMaps returns a with b merged over it, the way helm merges values.
func mergeMaps(a, b map[string]any) map[string]any {
	out := maps.Clone(a)
	if out == nil {
		out = map[string]any{}
	}
	for k, v := range b {
		if bm, ok := v.(map[string]any); ok {
			if am, ok := out[k].(map[string]any); ok {
				out[k] = mergeMaps(am, bm)
				continue
			}
		}
		out[k] = v
	}
	return out
}

// maskValues registers the text values with the masker, since values often
// hold passwords.
func maskValues(env reg.Env, v any) {
	switch x := v.(type) {
	case string:
		if len(x) >= 6 {
			env.Mask.Add(x)
		}
	case map[string]any:
		for _, e := range x {
			maskValues(env, e)
		}
	case []any:
		for _, e := range x {
			maskValues(env, e)
		}
	}
}

func (a *helmArgs) common(env reg.Env) (ns string, timeout time.Duration, err error) {
	if a.Release == "" {
		return "", 0, errors.New("release is required")
	}
	timeout, err = parseDuration(a.Timeout, 5*time.Minute)
	return nsOr(a.Namespace), timeout, err
}

func (a *helmArgs) waitStrategy() kube.WaitStrategy {
	if a.Wait {
		return kube.StatusWatcherStrategy
	}
	return kube.HookOnlyStrategy
}

func runHelm(ctx context.Context, env reg.Env, with map[string]any) (reg.Output, error) {
	var a helmArgs
	if err := decode(with, &a); err != nil {
		return reg.Output{}, err
	}
	if a.Action == "" {
		a.Action = "install"
	}
	if !slices.Contains([]string{"install", "upgrade", "delete", "get-values"}, a.Action) {
		return reg.Output{}, fmt.Errorf("action %q is not install, upgrade, delete or get-values", a.Action)
	}
	ns, timeout, err := a.common(env)
	if err != nil {
		return reg.Output{}, err
	}
	var ref chartRef
	var vals map[string]any
	if a.Action == "install" || a.Action == "upgrade" {
		if ref, err = a.resolveChart(env); err != nil {
			return reg.Output{}, err
		}
		if vals, err = a.valuesMap(env); err != nil {
			return reg.Output{}, err
		}
		maskValues(env, vals)
	}
	he, err := helmConnect(env, a.Kubeconfig, ns)
	if err != nil {
		return reg.Output{}, err
	}
	ctx, stop := helmContext(ctx, timeout+30*time.Second)
	defer stop()
	switch a.Action {
	case "delete":
		un := action.NewUninstall(he.cfg)
		un.IgnoreNotFound = true
		un.Timeout = timeout
		un.WaitStrategy = a.waitStrategy()
		res, err := un.Run(a.Release)
		if err != nil {
			return reg.Output{}, fmt.Errorf("release %s: %s", a.Release, err)
		}
		return jsonOut(env, map[string]any{"release": a.Release, "namespace": ns, "deleted": res != nil})
	case "get-values":
		v, err := action.NewGetValues(he.cfg).Run(a.Release)
		if err != nil {
			return reg.Output{}, fmt.Errorf("release %s: %s", a.Release, err)
		}
		maskValues(env, v)
		return jsonOut(env, v)
	}
	ch, err := he.loadChart(ctx, ref)
	if err != nil {
		return reg.Output{}, err
	}
	exists, err := he.exists(a.Release)
	if err != nil {
		return reg.Output{}, err
	}
	var rel *release.Release
	if exists {
		up := action.NewUpgrade(he.cfg)
		up.Namespace, up.Timeout, up.WaitStrategy = ns, timeout, a.waitStrategy()
		up.WaitForJobs = bool(a.Wait)
		up.Install = true
		up.SetRegistryClient(he.reg)
		r, err := up.RunWithContext(ctx, a.Release, ch, vals)
		if err != nil {
			return reg.Output{}, fmt.Errorf("release %s: %s", a.Release, err)
		}
		rel, _ = r.(*release.Release)
	} else {
		in := action.NewInstall(he.cfg)
		in.ReleaseName, in.Namespace, in.Timeout, in.WaitStrategy = a.Release, ns, timeout, a.waitStrategy()
		in.CreateNamespace = bool(a.CreateNamespace)
		in.WaitForJobs = bool(a.Wait)
		in.SetRegistryClient(he.reg)
		r, err := in.RunWithContext(ctx, ch, vals)
		if err != nil {
			return reg.Output{}, fmt.Errorf("release %s: %s", a.Release, err)
		}
		rel, _ = r.(*release.Release)
	}
	return jsonOut(env, summary(rel))
}

// helmContext is cancelled by the parent or after limit, until stop is called,
// and never afterwards. Helm's upgrade leaves a goroutine that waits for either
// the end of the upgrade or the end of its context. If both have happened when
// it first runs, it can pick the context and record the release that has just
// succeeded as failed. So a context handed to helm is not cancelled once helm
// has returned.
func helmContext(parent context.Context, limit time.Duration) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(context.WithoutCancel(parent))
	timer := time.AfterFunc(limit, func() { cancel(context.DeadlineExceeded) })
	unlink := context.AfterFunc(parent, func() { cancel(context.Cause(parent)) })
	return ctx, func() {
		timer.Stop()
		unlink()
	}
}

func jsonOut(env reg.Env, v any) (reg.Output, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return reg.Output{}, errors.New("result cannot be encoded")
	}
	return reg.Output{Stdout: capOutput(env.Mask, string(b))}, nil
}

func summary(r *release.Release) map[string]any {
	if r == nil {
		return map[string]any{}
	}
	m := map[string]any{"release": r.Name, "namespace": r.Namespace, "revision": r.Version}
	if r.Info != nil {
		m["status"] = string(r.Info.Status)
	}
	if r.Chart != nil && r.Chart.Metadata != nil {
		m["chart"], m["chart_version"], m["app_version"] = r.Chart.Metadata.Name, r.Chart.Metadata.Version, r.Chart.Metadata.AppVersion
	}
	return m
}

// purgeCaches removes what helm has put in its repository and content caches,
// which this process made for the job and nothing else uses.
func (he *helmEnv) purgeCaches() {
	for _, d := range []string{he.settings.RepositoryCache, he.settings.ContentCache} {
		if d == "" {
			continue
		}
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			_ = os.RemoveAll(filepath.Join(d, e.Name()))
		}
	}
}

// loadChart fetches the chart if it is remote, and loads it.
func (he *helmEnv) loadChart(ctx context.Context, ref chartRef) (*chart.Chart, error) {
	path := ref.locate
	switch {
	case ref.local:
	case ref.repoURL != "":
		p, err := fetchRepoChart(ctx, ref, he.settings.RepositoryCache)
		if err != nil {
			return nil, fmt.Errorf("chart %s cannot be fetched: %s", sourceName(ref.locate), err)
		}
		// Written by this process, sealed with the job's key.
		data, err := jobcrypt.ReadFile(p, maxChart)
		if err != nil {
			return nil, fmt.Errorf("chart cannot be loaded: %s", err)
		}
		c, err := loader.LoadArchive(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("chart cannot be loaded: %s", err)
		}
		return c, nil
	default: // OCI
		po := action.ChartPathOptions{Version: ref.version}
		in := action.NewInstall(he.cfg)
		in.ChartPathOptions = po
		in.SetRegistryClient(he.reg)
		// Helm writes the pulled chart into its caches, in clear, as a library
		// of this process would. The caches are emptied as soon as the chart
		// is in memory, or the pull failed.
		defer he.purgeCaches()
		p, err := in.ChartPathOptions.LocateChart(ref.locate, he.settings)
		if err != nil {
			return nil, fmt.Errorf("chart %s cannot be fetched: %s", sourceName(ref.locate), urlErr(err))
		}
		path = p
	}
	c, err := loader.Load(path)
	if err != nil {
		return nil, fmt.Errorf("chart cannot be loaded: %s", err)
	}
	return c, nil
}

func (he *helmEnv) exists(name string) (bool, error) {
	if _, err := he.cfg.Releases.Last(name); err != nil {
		if errors.Is(err, driver.ErrReleaseNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("release %s: %s", name, err)
	}
	return true, nil
}

// planHelm renders the release and compares it with the one on the cluster.
func planHelm(ctx context.Context, env reg.Env, with map[string]any) (string, error) {
	var a helmArgs
	if err := decode(with, &a); err != nil {
		return "", err
	}
	if a.Action == "" {
		a.Action = "install"
	}
	ns, timeout, err := a.common(env)
	if err != nil {
		return "", err
	}
	switch a.Action {
	case "delete":
		return fmt.Sprintf("would delete release %s in namespace %s\n", a.Release, ns), nil
	case "get-values":
		return "reads the values of release " + a.Release + "; changes nothing\n", nil
	case "install", "upgrade":
	default:
		return "", fmt.Errorf("action %q is not install, upgrade, delete or get-values", a.Action)
	}
	ref, err := a.resolveChart(env)
	if err != nil {
		return "", err
	}
	vals, err := a.valuesMap(env)
	if err != nil {
		return "", err
	}
	maskValues(env, vals)
	he, err := helmConnect(env, a.Kubeconfig, ns)
	if err != nil {
		return "", err
	}
	ch, err := he.loadChart(ctx, ref)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var note strings.Builder
	var current *release.Release
	reachable := he.cfg.KubeClient.IsReachable() == nil
	if reachable {
		if r, err := he.cfg.Releases.Last(a.Release); err == nil {
			current, _ = r.(*release.Release)
		} else if !errors.Is(err, driver.ErrReleaseNotFound) {
			fmt.Fprintf(&note, "note: the existing release cannot be read (%s)\n", err)
		}
	} else {
		note.WriteString("note: the cluster cannot be reached, so the rendered manifests are shown without a diff\n")
	}

	// Render with a dry run. Nothing is stored: a dry run keeps no record. Helm's
	// HideSecret would drop Secrets from the manifest, so the diff would show
	// them as removed; docsByKey hides their values instead.
	strategy := action.DryRunServer
	if !reachable {
		strategy = action.DryRunClient
	}
	rendered, err := dryRender(ctx, he, a, ns, ch, vals, current != nil, strategy)
	if err != nil && strategy == action.DryRunServer {
		fmt.Fprintf(&note, "note: a server dry run failed (%s); rendered without the cluster\n", env.Mask.String(err.Error()))
		rendered, err = dryRender(ctx, he, a, ns, ch, vals, current != nil, action.DryRunClient)
	}
	if err != nil {
		return "", fmt.Errorf("release %s cannot be rendered: %s", a.Release, err)
	}
	newDocs, err := docsByKey(rendered.Manifest)
	if err != nil {
		return "", errors.New("the rendered manifest cannot be shown")
	}
	var sb strings.Builder
	sb.WriteString(note.String())
	if current == nil {
		fmt.Fprintf(&sb, "release %s would be installed in namespace %s: %d resources\n", a.Release, ns, len(newDocs))
		for _, k := range slices.Sorted(maps.Keys(newDocs)) {
			fmt.Fprintf(&sb, "  + %s\n", k)
		}
		if !reachable {
			for _, k := range slices.Sorted(maps.Keys(newDocs)) {
				sb.WriteString("\n" + newDocs[k])
			}
		}
		return sb.String(), nil
	}
	oldDocs, err := docsByKey(current.Manifest)
	if err != nil {
		return "", errors.New("the manifest of the existing release cannot be shown")
	}
	fmt.Fprintf(&sb, "release %s would be upgraded from revision %d in namespace %s\n", a.Release, current.Version, ns)
	changes := 0
	keys := slices.Sorted(maps.Keys(mergeKeys(oldDocs, newDocs)))
	for _, k := range keys {
		o, hadOld := oldDocs[k]
		n, hasNew := newDocs[k]
		switch {
		case !hadOld:
			fmt.Fprintf(&sb, "%s: would be created\n%s", k, lineDiff("", k, "", n))
		case !hasNew:
			fmt.Fprintf(&sb, "%s: would be removed\n%s", k, lineDiff(k, "", o, ""))
		default:
			if d := lineDiff(k+" (release)", k+" (after upgrade)", o, n); d != "" {
				fmt.Fprintf(&sb, "%s: would change\n%s", k, d)
			} else {
				continue
			}
		}
		changes++
	}
	if changes == 0 {
		sb.WriteString("no change in the rendered manifests\n")
	}
	return sb.String(), nil
}

func mergeKeys(a, b map[string]string) map[string]struct{} {
	out := map[string]struct{}{}
	for k := range a {
		out[k] = struct{}{}
	}
	for k := range b {
		out[k] = struct{}{}
	}
	return out
}

func dryRender(ctx context.Context, he *helmEnv, a helmArgs, ns string, ch *chart.Chart, vals map[string]any, upgrade bool, strategy action.DryRunStrategy) (*release.Release, error) {
	if upgrade {
		up := action.NewUpgrade(he.cfg)
		up.Namespace, up.DryRunStrategy = ns, strategy
		up.Install = true
		up.SetRegistryClient(he.reg)
		r, err := up.RunWithContext(ctx, a.Release, ch, vals)
		if err != nil {
			return nil, err
		}
		rel, _ := r.(*release.Release)
		if rel == nil {
			return nil, errors.New("no release was rendered")
		}
		return rel, nil
	}
	in := action.NewInstall(he.cfg)
	in.ReleaseName, in.Namespace, in.DryRunStrategy = a.Release, ns, strategy
	in.CreateNamespace = bool(a.CreateNamespace)
	in.SetRegistryClient(he.reg)
	r, err := in.RunWithContext(ctx, ch, vals)
	if err != nil {
		return nil, err
	}
	rel, _ := r.(*release.Release)
	if rel == nil {
		return nil, errors.New("no release was rendered")
	}
	return rel, nil
}

// docsByKey splits a release manifest into its objects, rendered for display
// with Secret values hidden, keyed by kind, namespace and name.
func docsByKey(manifest string) (map[string]string, error) {
	objs, err := parseLenient(manifest)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, u := range objs {
		out[label(u)] = renderObject(u)
	}
	return out, nil
}

// parseLenient parses a manifest in which a document may lack a name (a
// List, for example). Documents that are not objects are skipped.
func parseLenient(manifest string) ([]*unstructured.Unstructured, error) {
	objs, err := parseManifests([]byte(manifest))
	if err != nil {
		return nil, err
	}
	sort.SliceStable(objs, func(i, j int) bool { return label(objs[i]) < label(objs[j]) })
	return objs, nil
}
