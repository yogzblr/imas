package gossx

// The Windows checks. Nothing here calls Windows: the host does (host_windows.go),
// so that these rules are tested on every OS.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/goss-org/goss/resource"
	"github.com/goss-org/goss/system"
	"github.com/goss-org/goss/util"

	"github.com/yogzblr/imas/v2/internal/secret"
)

// host reads the machine. Every method only reads, and returns an error when it
// cannot give a definite answer.
type host interface {
	// A service that does not exist is errNoService: the check fails, whatever
	// it asserts, so a misspelt name cannot pass `running: false`.
	serviceRunning(name string) (bool, error)
	serviceEnabled(name string) (bool, error)
	// packages returns what could be listed, and an error if that is not
	// everything.
	packages() ([]installedPackage, error)
	// listeners maps a local port to the addresses it listens on, for tcp,
	// tcp6, udp or udp6.
	listeners(network string) (map[uint16][]string, error)
	// features maps a lower case feature name to its state.
	features(ctx context.Context) (map[string]featureState, error)
	// registryKey returns a nil key and no error if there is no such key.
	registryKey(hive, path string, view int) (registryKey, error)
}

// errNoService is what the host returns for a service that does not exist.
var errNoService = errors.New("no such service")

type installedPackage struct{ name, version string }

// featureState is a feature's installed state, or why it cannot be told.
type featureState struct {
	installed bool
	err       error
}

// validateWindows runs a gossfile on Windows. The report is goss's.
func validateWindows(ctx context.Context, cfg *util.Config, h host, m *secret.Masker) (Result, error) {
	var res Result
	l, err := load("windows", cfg.Spec, cfg.VarsInline)
	if err != nil {
		return res, fmt.Errorf("goss: %w", err)
	}
	if l.tests() == 0 {
		return res, fmt.Errorf("goss: found 0 tests, source: %v", cfg.Spec)
	}
	for name, s := range l.goss.Services {
		if s.RunLevels != nil {
			return res, fmt.Errorf("goss: service %q: runlevels is not supported on windows", name)
		}
	}

	q := newQueries(ctx, h)
	sys := system.New("")
	sys.NewService = func(_ context.Context, name string, _ *system.System, _ util.Config) system.Service {
		return &winService{h: h, name: name}
	}
	sys.NewPackage = func(_ context.Context, name string, _ *system.System, _ util.Config) system.Package {
		return &winPackage{q: q, name: name}
	}
	sys.NewPort = func(_ context.Context, name string, _ *system.System, _ util.Config) system.Port {
		return &winPort{q: q, name: name}
	}

	var checks []func() []resource.TestResult
	for _, r := range l.goss.Resources() {
		checks = append(checks, func() []resource.TestResult { return r.Validate(sys) })
	}
	for _, s := range l.registry {
		checks = append(checks, func() []resource.TestResult { return s.validate(h) })
	}
	for _, s := range l.features {
		checks = append(checks, func() []resource.TestResult { return s.validate(q) })
	}

	results := runChecks(checks, cfg.MaxConcurrent)

	res, err = report(results)
	if err == nil && len(l.registry) > 0 {
		res.Report, err = maskRegistry(res.Report, m)
	}
	return res, err
}

// runChecks runs the checks on a pool of workers and returns their results.
func runChecks(checks []func() []resource.TestResult, maxConcurrent int) <-chan []resource.TestResult {
	results := make(chan []resource.TestResult)
	todo := make(chan func() []resource.TestResult)
	var wg sync.WaitGroup
	for range max(1, min(runtime.NumCPU()*5, maxConcurrent)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for check := range todo {
				results <- check()
			}
		}()
	}
	go func() {
		for _, check := range checks {
			todo <- check
		}
		close(todo)
		wg.Wait()
		close(results)
	}()
	return results
}

// queries asks the host once per run for what several resources share.
type queries struct {
	packages  func() ([]installedPackage, error)
	features  func() (map[string]featureState, error)
	listeners map[string]func() (map[uint16][]string, error)
}

var networks = []string{"tcp", "tcp6", "udp", "udp6"}

func newQueries(ctx context.Context, h host) *queries {
	q := &queries{
		listeners: map[string]func() (map[uint16][]string, error){},
		features: sync.OnceValues(func() (map[string]featureState, error) {
			return h.features(ctx)
		}),
	}
	var once sync.Once
	var pkgs []installedPackage
	var err error
	q.packages = func() ([]installedPackage, error) {
		once.Do(func() { pkgs, err = h.packages() })
		return pkgs, err
	}
	for _, n := range networks {
		q.listeners[n] = sync.OnceValues(func() (map[uint16][]string, error) { return h.listeners(n) })
	}
	return q
}

type winService struct {
	h    host
	name string
}

func (s *winService) Service() string        { return s.name }
func (s *winService) Running() (bool, error) { return s.check(s.h.serviceRunning) }
func (s *winService) Enabled() (bool, error) { return s.check(s.h.serviceEnabled) }
func (s *winService) Exists() (bool, error)  { return false, errors.New("not used") }
func (s *winService) RunLevels() ([]string, error) {
	return nil, errors.New("runlevels is not supported on windows")
}

func (s *winService) check(f func(string) (bool, error)) (bool, error) {
	// The SCM allows neither slash in a name, so no such service can be asked
	// about.
	if s.name == "" || len(s.name) > 256 || strings.ContainsAny(s.name, "/\\\x00") {
		return false, fmt.Errorf("%q is not a service name", s.name)
	}
	v, err := f(s.name)
	if err != nil {
		return false, fmt.Errorf("cannot query service %q: %w", s.name, err)
	}
	return v, nil
}

type winPackage struct {
	q    *queries
	name string
}

func (p *winPackage) Name() string          { return p.name }
func (p *winPackage) Exists() (bool, error) { return p.Installed() }

// matching returns the entries whose DisplayName is the name, ignoring case as
// the registry does.
func (p *winPackage) matching() ([]installedPackage, error) {
	all, err := p.q.packages()
	var found []installedPackage
	for _, e := range all {
		if strings.EqualFold(e.name, p.name) {
			found = append(found, e)
		}
	}
	return found, err
}

// Installed is true for any match. Without one, it is false only if every
// entry could be read.
func (p *winPackage) Installed() (bool, error) {
	found, err := p.matching()
	if len(found) > 0 {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("cannot list installed packages: %w", err)
	}
	return false, nil
}

// Versions needs the whole list: a version missing from it must not look absent.
func (p *winPackage) Versions() ([]string, error) {
	found, err := p.matching()
	if err != nil {
		return nil, fmt.Errorf("cannot list installed packages: %w", err)
	}
	versions := []string{}
	for _, e := range found {
		if e.version != "" {
			versions = append(versions, e.version)
		}
	}
	return versions, nil
}

type winPort struct {
	q    *queries
	name string // "80" or "network:80"
}

func (p *winPort) Port() string {
	if !strings.Contains(p.name, ":") {
		return "tcp:" + p.name
	}
	return p.name
}

func (p *winPort) Exists() (bool, error) { return p.Listening() }

func (p *winPort) Listening() (bool, error) {
	ips, err := p.addresses()
	return len(ips) > 0, err
}

func (p *winPort) IP() ([]string, error) { return p.addresses() }

func (p *winPort) addresses() ([]string, error) {
	network, number, _ := strings.Cut(p.Port(), ":")
	list, ok := p.q.listeners[network]
	n, err := strconv.ParseUint(number, 10, 16)
	if !ok || err != nil || n == 0 {
		return nil, fmt.Errorf("%q is not a port: write tcp:, tcp6:, udp: or udp6: and a number from 1 to 65535", p.name)
	}
	all, err := list()
	if err != nil {
		return nil, fmt.Errorf("cannot list %s ports: %w", network, err)
	}
	return slices.Clone(all[uint16(n)]), nil
}

// maskRegistry removes variable values from the registry results. Registry data
// can hold secrets; only values the gossfile names are read into the report.
func maskRegistry(report []byte, m *secret.Masker) ([]byte, error) {
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(string(report)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New("goss: cannot read the report")
	}
	results, _ := doc["results"].([]any)
	for _, r := range results {
		if r, ok := r.(map[string]any); ok && r["resource-type"] == "Registry" {
			maskStrings(r, m)
		}
	}
	return json.Marshal(doc)
}

func maskStrings(v any, m *secret.Masker) any {
	switch x := v.(type) {
	case string:
		return m.String(x)
	case map[string]any:
		for k, e := range x {
			x[k] = maskStrings(e, m)
		}
	case []any:
		for i, e := range x {
			x[i] = maskStrings(e, m)
		}
	}
	return v
}
