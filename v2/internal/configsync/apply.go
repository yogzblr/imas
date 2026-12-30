package configsync

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// reasonText turns an error and its output into the reason sent to the server.
func reasonText(what string, out string, err error) string {
	r := what + ": " + detail(err.Error())
	if out != "" {
		r += ": " + out
	}
	return r
}

// dirs of a collector's config directory.
func stagingDir(d string) string  { return filepath.Clean(d) + ".new" }
func lastGoodDir(d string) string { return filepath.Clean(d) + ".last-good" }

// sameDir reports whether dir holds exactly these files with these contents.
// A directory that is missing equals an empty set.
func sameDir(dir string, files []SetFile) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return errors.Is(err, os.ErrNotExist) && len(files) == 0
	}
	if len(entries) != len(files) {
		return false
	}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(dir, f.Name))
		if err != nil || ContentHash(data) != f.SHA256 {
			return false
		}
	}
	return true
}

// writeSet makes dir hold the files. The permissions and, on Unix, the owner
// are taken from like, the directory it is about to replace: its own, and each
// file's of the same name. A new file gets the read and write bits of like.
func writeSet(dir string, files []SetFile, like string) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	dirMode := os.FileMode(0o755)
	live, err := os.Stat(like)
	if err == nil {
		dirMode = live.Mode().Perm()
		keepOwner(dir, live)
	}
	for _, f := range files {
		// Names are checked by ValidName: no separators, never "." or "..".
		path, mode, owner := filepath.Join(dir, f.Name), dirMode&0o666|0o600, live
		if old, err := os.Lstat(filepath.Join(like, f.Name)); err == nil && old.Mode().IsRegular() {
			mode, owner = old.Mode().Perm(), old
		}
		if err := createFile(path, f.Content); err != nil {
			return err
		}
		keepOwner(path, owner)
		if err := os.Chmod(path, mode); err != nil {
			return err
		}
	}
	return os.Chmod(dir, dirMode)
}

// createFile writes a file that is not there yet; it never writes through a
// link.
func createFile(path string, content []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func filePaths(dir string, files []SetFile) []string {
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = filepath.Join(dir, f.Name)
	}
	sort.Strings(paths) // names start with three digits: name order
	return paths
}

// validate runs the collector's own check on the staged set. A "{main}" in
// the command is a file written beside the staging directory that includes
// every file of the set, one "@INCLUDE" line each, for Fluent Bit: its
// "--config" given more than once uses only the last file, so a dry run of
// the files one by one would check one file and call the set valid.
func validate(ctx context.Context, c settings.Collector, stage string, files []SetFile) (string, error) {
	step := c.Validate
	uses := false
	for _, a := range step.Command {
		uses = uses || strings.Contains(a, "{main}")
	}
	if uses {
		main := stage + ".main"
		defer os.Remove(main)
		var b strings.Builder
		for _, p := range filePaths(stage, files) {
			p = filepath.ToSlash(p)
			if strings.ContainsAny(p, " \t\r\n") {
				return "", errors.New("{main} needs a staging path without spaces")
			}
			b.WriteString("@INCLUDE " + p + "\n")
		}
		if err := os.RemoveAll(main); err != nil {
			return "", err
		}
		if err := createFile(main, []byte(b.String())); err != nil {
			return "", err
		}
		cmd := make(settings.Command, len(step.Command))
		for i, a := range step.Command {
			cmd[i] = strings.ReplaceAll(a, "{main}", main)
		}
		step.Command = cmd
	}
	return runStep(ctx, step, "", stage, filePaths(stage, files), stepTimeout(c))
}

// reloadStep is the step that makes a collector pick up a new set.
func reloadStep(c settings.Collector) (step settings.Step, method string) {
	if c.Reload != nil {
		return *c.Reload, http_POST
	}
	return *c.Restart, http_POST
}

const http_POST = "POST"

// probe runs the health step once.
func probe(ctx context.Context, c settings.Collector) (string, error) {
	return runStep(ctx, c.Health, "GET", c.ConfigDir, nil, stepTimeout(c))
}

func healthOf(err error) string {
	switch {
	case err == nil:
		return HealthHealthy
	case errors.Is(err, errNotRunning):
		return HealthStopped
	default:
		return HealthUnhealthy
	}
}

// waitHealthy polls the health step until it passes or the time is up.
func waitHealthy(ctx context.Context, c settings.Collector) (string, error) {
	deadline := time.Now().Add(stepTimeout(c))
	for {
		out, err := probe(ctx, c)
		if err == nil || ctx.Err() != nil || time.Now().Add(healthPoll).After(deadline) {
			return out, err
		}
		select {
		case <-ctx.Done():
			return out, err
		case <-time.After(healthPoll):
		}
	}
}

// recoverDir completes or undoes a switch that a crash interrupted: with the
// live directory missing the last good one comes back, and a leftover staging
// directory goes. It reports whether it put the last good set back.
func recoverDir(dir string) (restored bool, err error) {
	if err := os.RemoveAll(stagingDir(dir)); err != nil {
		return false, err
	}
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat(lastGoodDir(dir)); err == nil {
			return true, os.Rename(lastGoodDir(dir), dir)
		}
	}
	return false, nil
}

// applyCollector puts files in place for one collector and returns its new
// state. On any failure the last good set is back in place and the reason says
// what failed. It never touches another collector.
//
// Sequence: write to <dir>.new, validate there, move the live directory to
// <dir>.last-good, move the new one in, reload (or restart), wait for health.
func applyCollector(ctx context.Context, name string, c settings.Collector, files []SetFile, setHash string, begin func() error) CollectorState {
	fail := func(reason string) CollectorState {
		_, err := probe(ctx, c)
		return CollectorState{State: StateFailed, Health: healthOf(err), Reason: reason}
	}
	ok := func(out error) CollectorState {
		return CollectorState{State: StateApplied, Health: healthOf(out), LastGoodHash: setHash}
	}

	if _, err := recoverDir(c.ConfigDir); err != nil {
		return fail(reasonText("recover", "", err))
	}
	if sameDir(c.ConfigDir, files) {
		// Nothing changed for this collector: no reload.
		_, err := probe(ctx, c)
		return ok(err)
	}

	stage, prev := stagingDir(c.ConfigDir), lastGoodDir(c.ConfigDir)
	if err := writeSet(stage, files, c.ConfigDir); err != nil {
		os.RemoveAll(stage)
		return fail(reasonText("write", "", err))
	}
	if len(files) > 0 { // there is nothing to validate in an empty set
		if out, err := validate(ctx, c, stage, files); err != nil {
			os.RemoveAll(stage)
			return fail(reasonText("validate", out, err))
		}
	}

	// A .last-good left by an earlier switch goes first: recovery takes one that
	// it finds beside an "applying" collector to be from this switch.
	if err := os.RemoveAll(prev); err != nil {
		os.RemoveAll(stage)
		return fail(reasonText("switch", "", err))
	}
	if err := begin(); err != nil { // records "applying" before the switch
		os.RemoveAll(stage)
		return fail(reasonText("state", "", err))
	}
	hadLive := false
	if _, err := os.Stat(c.ConfigDir); err == nil {
		hadLive = true
		if err := os.Rename(c.ConfigDir, prev); err != nil {
			os.RemoveAll(stage)
			return fail(reasonText("switch", "", err))
		}
	}
	if err := os.Rename(stage, c.ConfigDir); err != nil {
		if hadLive {
			os.Rename(prev, c.ConfigDir)
		}
		os.RemoveAll(stage)
		return fail(reasonText("switch", "", err))
	}

	step, method := reloadStep(c)
	out, err := runStep(ctx, step, method, c.ConfigDir, filePaths(c.ConfigDir, files), stepTimeout(c))
	what := "reload"
	if err == nil {
		what = "health"
		out, err = waitHealthy(ctx, c)
	}
	if err == nil {
		return ok(nil)
	}
	reason := reasonText(what, out, err)

	// Back to the last good set, and make the collector use it again. Use a
	// context of its own so that a cancelled one does not leave the bad set.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*stepTimeout(c))
	defer cancel()
	if rerr := os.RemoveAll(c.ConfigDir); rerr != nil {
		return CollectorState{State: StateFailed, Health: HealthUnhealthy, Reason: reason + "; rollback: " + detail(rerr.Error())}
	}
	if hadLive {
		if rerr := os.Rename(prev, c.ConfigDir); rerr != nil {
			return CollectorState{State: StateFailed, Health: HealthUnhealthy, Reason: reason + "; rollback: " + detail(rerr.Error())}
		}
	}
	rstep, rmethod := reloadStep(c)
	if _, rerr := runStep(rctx, rstep, rmethod, c.ConfigDir, nil, stepTimeout(c)); rerr == nil {
		_, rerr = waitHealthy(rctx, c)
		_ = rerr
	}
	_, perr := probe(rctx, c)
	return CollectorState{State: StateFailed, Health: healthOf(perr), Reason: reason}
}
