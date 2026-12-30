package kube

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// cluster is one connection to a Kubernetes API server.
type cluster struct {
	raw    *clientcmdapi.Config
	cfg    *rest.Config
	cs     kubernetes.Interface
	dyn    dynamic.Interface
	mapper meta.RESTMapper
}

// connect opens a cluster from a kubeconfig value. Tests replace it with a
// fake cluster.
var connect = realConnect

func realConnect(env registry.Env, kubeconfig string) (*cluster, error) {
	raw, err := loadKubeconfig(env, kubeconfig)
	if err != nil {
		return nil, err
	}
	cc := clientcmd.NewDefaultClientConfig(*raw, &clientcmd.ConfigOverrides{})
	cfg, err := cc.ClientConfig()
	if err != nil {
		return nil, errors.New("kubeconfig is not usable: " + env.Mask.String(err.Error()))
	}
	cfg.UserAgent = "imas-agent-appdeploy"
	cfg.QPS, cfg.Burst = 50, 100
	c := &cluster{raw: raw, cfg: cfg}
	if c.cs, err = kubernetes.NewForConfig(cfg); err != nil {
		return nil, errors.New(env.Mask.String(err.Error()))
	}
	if c.dyn, err = dynamic.NewForConfig(cfg); err != nil {
		return nil, errors.New(env.Mask.String(err.Error()))
	}
	dc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return nil, errors.New(env.Mask.String(err.Error()))
	}
	c.mapper = restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(dc))
	return c, nil
}

// isInline tells YAML content from a file path.
func isInline(s string) bool {
	return strings.ContainsAny(s, "\r\n") || strings.HasPrefix(strings.TrimSpace(s), "apiVersion:")
}

// loadKubeconfig reads a kubeconfig that is a path or inline YAML. Inline
// content stays in memory. A relative path starts in the bundle. The
// credentials in it are registered with the masker.
//
// A kubeconfig can name a program to run to get a credential, skip
// verification of the server, or name files on this host to read. None is
// allowed: the job's action list says which programs may run, nothing may turn
// off TLS checks, and a token or key read from a host file would be sent to a
// server the same kubeconfig names. Certificates, keys and tokens are inline.
func loadKubeconfig(env registry.Env, kubeconfig string) (*clientcmdapi.Config, error) {
	if strings.TrimSpace(kubeconfig) == "" {
		return nil, errors.New("kubeconfig is required")
	}
	var data []byte
	if isInline(kubeconfig) {
		env.Mask.Add(kubeconfig)
		data = []byte(kubeconfig)
	} else {
		p := kubeconfig
		if !filepath.IsAbs(p) {
			var err error
			if p, err = within(env.ManifestDir, p); err != nil {
				return nil, fmt.Errorf("kubeconfig: %w", err)
			}
		}
		var err error
		if data, err = os.ReadFile(p); err != nil {
			return nil, errors.New("kubeconfig cannot be read")
		}
	}
	raw, err := clientcmd.Load(data)
	if err != nil {
		return nil, errors.New("kubeconfig is not valid YAML")
	}
	for name, a := range raw.AuthInfos {
		env.Mask.Add(a.Token, a.Password, string(a.ClientKeyData))
		if a.Exec != nil || a.AuthProvider != nil {
			return nil, fmt.Errorf("kubeconfig user %q runs a program for its credentials, which is not allowed", name)
		}
		for field, file := range map[string]string{"tokenFile": a.TokenFile, "client-certificate": a.ClientCertificate, "client-key": a.ClientKey} {
			if file != "" {
				return nil, fmt.Errorf("kubeconfig user %q names a file in %s, which is not allowed: give the value inline", name, field)
			}
		}
	}
	for name, c := range raw.Clusters {
		// Without a scheme, and by default, the client speaks plain HTTP: the
		// objects applied, Secrets among them, would cross the network in clear.
		if u, err := url.Parse(c.Server); err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("kubeconfig cluster %q: server must be an https URL", name)
		}
		if c.InsecureSkipTLSVerify {
			return nil, fmt.Errorf("kubeconfig cluster %q skips TLS verification, which is not allowed", name)
		}
		if c.CertificateAuthority != "" {
			return nil, fmt.Errorf("kubeconfig cluster %q names a file in certificate-authority, which is not allowed: give certificate-authority-data", name)
		}
		if c.ProxyURL != "" {
			env.Mask.Add(c.ProxyURL)
		}
	}
	return raw, nil
}

// within resolves a relative path below base and refuses one that leaves it.
func within(base, rel string) (string, error) {
	if base == "" {
		return "", errors.New("no bundle directory")
	}
	if filepath.IsAbs(rel) {
		return "", errors.New("path must be relative to the bundle")
	}
	p := filepath.Join(base, rel)
	r, err := filepath.Rel(base, p)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", errors.New("path leaves the bundle")
	}
	return p, nil
}

// act is the common shape of an action: its argument struct says which fields
// exist, and required lists the ones that must be present.
type act struct {
	name     string
	proto    any
	required []string
	run      func(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error)
}

func (a act) Check(with map[string]any) error {
	if err := registry.CheckKeys(with, a.proto); err != nil {
		return fmt.Errorf("kube: %s: %w", a.name, err)
	}
	for _, k := range a.required {
		if _, ok := with[k]; !ok {
			return fmt.Errorf("kube: %s: missing field %q", a.name, k)
		}
	}
	return nil
}

func (a act) Run(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	out, err := a.run(ctx, env, with)
	if err != nil {
		return out, wrap(env, a.name, err)
	}
	return out, nil
}

// planned is an action that can also show what it would change.
type planned struct {
	act
	plan func(ctx context.Context, env registry.Env, with map[string]any) (string, error)
}

func (p planned) Plan(ctx context.Context, env registry.Env, with map[string]any) (string, error) {
	s, err := p.plan(ctx, env, with)
	if err != nil {
		return "", wrap(env, p.name, err)
	}
	return env.Mask.String(s), nil
}

// wrap gives an error the form <component>: <action>: <detail>, with secrets
// removed.
func wrap(env registry.Env, name string, err error) error {
	msg := env.Mask.String(err.Error())
	if strings.HasPrefix(msg, "kube: ") {
		return errors.New(msg)
	}
	return fmt.Errorf("kube: %s: %s", name, msg)
}

// decode checks and decodes the rendered with block.
func decode(with map[string]any, v any) error { return registry.Decode(with, v) }

func register(a registry.Action, name string) { registry.Register(name, a) }

// parseDuration reads a duration such as "30s" or a plain number of seconds.
func parseDuration(s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration %q must be positive", s)
	}
	return d, nil
}

// maxOutput caps what an action returns as step output.
const maxOutput = 1 << 20

// A secret that the cap goes through is removed whole.
func capOutput(mask *secret.Masker, s string) string {
	if len(s) > maxOutput {
		return mask.Head(s, maxOutput) + "\n[truncated]"
	}
	return s
}

// num is an integer that may arrive as a JSON number or as a string, since a
// rendered template yields text.
type num int64

func (n *num) UnmarshalJSON(b []byte) error {
	v, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(string(b)), `"`), 10, 64)
	if err != nil {
		return errors.New("not a whole number")
	}
	*n = num(v)
	return nil
}

// flag is a bool that may arrive as true or "true".
type flag bool

func (f *flag) UnmarshalJSON(b []byte) error {
	v, err := strconv.ParseBool(strings.Trim(strings.TrimSpace(string(b)), `"`))
	if err != nil {
		return errors.New("not a bool")
	}
	*f = flag(v)
	return nil
}
