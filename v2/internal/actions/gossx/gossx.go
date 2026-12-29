// Package gossx is the "goss" action. goss is linked as a library
// (github.com/goss-org/goss). A goss file can run commands, so the agent allows
// it only by name.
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

	"github.com/goss-org/goss"
	"github.com/goss-org/goss/outputs"
	"github.com/goss-org/goss/util"
	"go.yaml.in/yaml/v3"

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
		r, err := validate(cfg)
		done <- outcome{r, err}
	}()
	select {
	case o := <-done:
		return o.res, o.err
	case <-ctx.Done():
		// The goroutine is left to finish; the executor child exits with the
		// action.
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return res, errors.New("goss: timed out")
		}
		return res, errors.New("goss: cancelled")
	}
}

// unsupported lists, by GOOS, the resource types that goss v0.4.10 does not
// implement there. They are refused rather than run: on Windows the "port"
// resource finds no listener at all (GOnetstat reads /proc), so "listening:
// false" would pass for a port that is open.
var unsupported = map[string][]string{
	"windows": {"port", "package", "service", "mount", "kernel-param"},
}

// checkSupported renders the gossfile the way goss will and refuses resource
// types that cannot be trusted on this OS. Files pulled in with "gossfile:" are
// not looked at.
func checkSupported(goos, gossfile, inlineVars string) error {
	bad := unsupported[goos]
	if len(bad) == 0 {
		return nil
	}
	filter, err := goss.NewTemplateFilter("", inlineVars)
	if err != nil {
		return fmt.Errorf("goss: %w", err)
	}
	rendered, err := filter([]byte(gossfile))
	if err != nil {
		return fmt.Errorf("goss: %w", err)
	}
	var doc map[string]any
	if yaml.Unmarshal(rendered, &doc) != nil {
		return nil // goss reports the parse error
	}
	for _, t := range bad {
		if _, ok := doc[t]; ok {
			return fmt.Errorf("goss: resource type %q is not supported on %s", t, goos)
		}
	}
	return nil
}

func validate(cfg *util.Config) (Result, error) {
	var res Result
	results, err := goss.ValidateResults(cfg)
	if err != nil {
		// Parse and template errors: they name the problem, and the masker in
		// Run removes variable values.
		return res, fmt.Errorf("goss: %w", err)
	}
	out, err := outputs.GetOutputer("json")
	if err != nil {
		return res, fmt.Errorf("goss: %w", err)
	}
	var buf bytes.Buffer
	code := out.Output(&buf, results, util.OutputConfig{FormatOptions: []string{"sort"}})
	res.Passed = code == 0
	res.Report = bytes.TrimSpace(buf.Bytes())
	if len(res.Report) > actions.MaxOutput {
		res.Report, res.Truncated = failuresOnly(res.Report), true
	}
	return res, nil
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
