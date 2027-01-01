// Package gossx is the "goss" action. goss is linked as a library
// (github.com/goss-org/goss). A goss file can run commands, so the agent allows
// it only by name.
//
// On Windows goss's own service, package and port checks do not work, and it
// has no registry or windows-feature type, so the agent loads the file and runs
// the checks itself (load.go, windows.go).
//
// goss reads its spec from a file, so the gossfile is written to a private
// directory made with os.MkdirTemp (under the job's TMPDIR) and removed before
// Run returns. The variables never touch the disk: they are passed inline.
package gossx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/goss-org/goss"
	"github.com/goss-org/goss/outputs"
	"github.com/goss-org/goss/resource"
	"github.com/goss-org/goss/system"
	"github.com/goss-org/goss/util"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// Args matches schemas/action-goss.json: the file and its variables travel in
// the payload.
type Args struct {
	Gossfile string         `json:"gossfile"`
	Vars     map[string]any `json:"vars,omitempty"`
}

// Result is goss's pass and fail report.
type Result struct {
	Passed bool `json:"passed"`
	// Report is goss's own JSON output: "results" and "summary". Passed
	// results are dropped, leaving the summary and the failures, if the full
	// report would not fit in a job result.
	Report    json.RawMessage `json:"report"`
	Truncated bool            `json:"truncated,omitempty"`
}

// goss keeps the template filter in a package variable, and logs through the
// standard logger. One validation at a time.
var mu sync.Mutex

// Run validates the host. A failed validation is a Result with Passed false and
// no error.
func Run(ctx context.Context, a Args) (res Result, err error) {
	if strings.TrimSpace(a.Gossfile) == "" {
		return res, errors.New("goss: gossfile is empty")
	}
	var m secret.Masker
	collect(&m, a.Vars)
	defer func() {
		if err != nil {
			err = errors.New(m.String(err.Error()))
		}
	}()
	inline := ""
	if len(a.Vars) > 0 {
		b, err := json.Marshal(a.Vars)
		if err != nil {
			return res, errors.New("goss: vars cannot be encoded")
		}
		inline = string(b)
	}

	if err := checkSupported(runtime.GOOS, a.Gossfile, inline); err != nil {
		return res, err
	}

	dir, err := os.MkdirTemp("", "imas-goss-")
	if err != nil {
		return res, errors.New("goss: cannot make a working directory")
	}
	defer os.RemoveAll(dir)
	spec := filepath.Join(dir, "goss.yaml")
	if err := os.WriteFile(spec, []byte(a.Gossfile), 0o600); err != nil {
		return res, errors.New("goss: cannot write the gossfile")
	}
	cfg, err := util.NewConfig(util.WithSpecFile(spec))
	if err != nil {
		return res, fmt.Errorf("goss: %w", err)
	}
	cfg.VarsInline = inline

	type outcome struct {
		res Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		mu.Lock()
		defer mu.Unlock()
		// goss logs what it finds at debug level. The report is the record.
		prev := log.Writer()
		log.SetOutput(io.Discard)
		defer log.SetOutput(prev)
		var r Result
		var err error
		if runtime.GOOS == "windows" {
			r, err = validateWindows(ctx, cfg, newHost(), &m)
		} else {
			r, err = validate(cfg)
		}
		if err == nil {
			r = limit(r)
		}
		done <- outcome{r, err}
	}()
	select {
	case o := <-done:
		return o.res, o.err
	case <-ctx.Done():
		// The goroutine is left to finish; the executor child exits with the
		// action. On Windows it is given a moment, so that a PowerShell the
		// deadline is killing is gone before the child is.
		if runtime.GOOS == "windows" {
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return res, errors.New("goss: timed out")
		}
		return res, errors.New("goss: cancelled")
	}
}

// unsupported lists the resource types that are refused rather than run. On
// Windows goss v0.4.10 does not implement "mount" or "kernel-param". "registry"
// and "windows-feature" are the agent's own and exist only on Windows; goss
// would silently ignore them.
func unsupported(goos string) []string {
	if goos == "windows" {
		return []string{"mount", "kernel-param"}
	}
	return []string{registryType, featureType}
}

// checkSupported renders the gossfile the way goss will and refuses resource
// types that cannot be trusted on this OS. Files pulled in with "gossfile:" are
// checked by load.
func checkSupported(goos, gossfile, inlineVars string) error {
	filter, err := goss.NewTemplateFilter("", inlineVars)
	if err != nil {
		return fmt.Errorf("goss: %w", err)
	}
	rendered, err := filter([]byte(gossfile))
	if err != nil {
		return fmt.Errorf("goss: %w", err)
	}
	if err := checkDocument(goos, rendered); err != nil {
		return fmt.Errorf("goss: %w", err)
	}
	return nil
}

func validate(cfg *util.Config) (Result, error) {
	var res Result
	// goss reads included files itself, so they are looked at first. Only a
	// refusal counts here; goss reports everything else.
	var refused *refusedError
	if _, err := load(runtime.GOOS, cfg.Spec, cfg.VarsInline); errors.As(err, &refused) {
		return res, fmt.Errorf("goss: %w", err)
	}
	// The gossfile is read as goss reads it and run on goss's own system, with
	// one change: a service that does not exist fails (service.go).
	l, err := load(runtime.GOOS, cfg.Spec, cfg.VarsInline)
	if err != nil {
		// Parse and template errors: they name the problem, and the masker in
		// Run removes variable values.
		return res, fmt.Errorf("goss: %w", err)
	}
	if l.tests() == 0 {
		return res, fmt.Errorf("goss: found 0 tests, source: %v", cfg.Spec)
	}
	sys := system.New(cfg.PackageManager)
	strictServices(sys)
	var checks []func() []resource.TestResult
	for _, r := range l.goss.Resources() {
		checks = append(checks, func() []resource.TestResult { return r.Validate(sys) })
	}
	return report(runChecks(checks, cfg.MaxConcurrent))
}

// report writes goss's JSON report.
func report(results <-chan []resource.TestResult) (Result, error) {
	var res Result
	out, err := outputs.GetOutputer("json")
	if err != nil {
		return res, fmt.Errorf("goss: %w", err)
	}
	var buf bytes.Buffer
	code := out.Output(&buf, results, util.OutputConfig{FormatOptions: []string{"sort"}})
	res.Passed = code == 0
	res.Report = bytes.TrimSpace(buf.Bytes())
	return res, nil
}

// limit cuts a report that would not fit in a job result.
func limit(res Result) Result {
	if len(res.Report) > actions.MaxOutput {
		res.Report, res.Truncated = failuresOnly(res.Report), true
	}
	return res
}

// failuresOnly keeps the summary and the results that failed.
func failuresOnly(report []byte) json.RawMessage {
	var doc struct {
		Results []map[string]any `json:"results"`
		Summary json.RawMessage  `json:"summary"`
	}
	if json.Unmarshal(report, &doc) != nil {
		return json.RawMessage(`{"results":[],"summary":null}`)
	}
	kept := []map[string]any{}
	size := 0
	for _, r := range doc.Results {
		if ok, _ := r["successful"].(bool); ok {
			continue
		}
		b, _ := json.Marshal(r)
		if size += len(b); size > actions.MaxOutput/2 {
			break
		}
		kept = append(kept, r)
	}
	b, _ := json.Marshal(map[string]any{"results": kept, "summary": doc.Summary})
	return b
}

// collect registers every string in v with the masker.
func collect(m *secret.Masker, v any) {
	switch x := v.(type) {
	case string:
		if len(x) >= 4 {
			m.Add(x)
			// As goss's summary lines write it: <, > and & not escaped.
			var b bytes.Buffer
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(false)
			if enc.Encode(x) == nil {
				m.Add(strings.Trim(strings.TrimSpace(b.String()), `"`))
			}
		}
	case map[string]any:
		for _, e := range x {
			collect(m, e)
		}
	case []any:
		for _, e := range x {
			collect(m, e)
		}
	}
}

func init() { actions.Register("goss", action) }

func action(ctx context.Context, req actions.Request) actions.Response {
	var a Args
	if err := actions.Decode(req.With, &a); err != nil {
		return actions.Fail(fmt.Errorf("goss: %w", err))
	}
	res, err := Run(ctx, a)
	if err != nil {
		return actions.Fail(err)
	}
	out, err := json.Marshal(res)
	if err != nil {
		return actions.Fail(err)
	}
	r := actions.Response{Output: out, Truncated: res.Truncated}
	if !res.Passed {
		r.ExitCode, r.Error = 1, "goss: validation failed"
	}
	return r
}
