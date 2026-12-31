// Package joblog writes the agent's JSON job log. It takes a fixed set of
// fields, so that payloads, parameters, outputs and "with" values have no way
// in, and masks what it is given.
package joblog

import (
	"context"
	"io"
	"log/slog"
	"time"

	"github.com/yogzblr/imas/v2/internal/secret"
)

// Scopes and phases of events.
const (
	ScopeAgent = "agent"
	ScopeRun   = "run"
	ScopeLayer = "layer"
	ScopeJob   = "job"
	ScopeStep  = "step"

	Started   = "started"
	Completed = "completed"
	Failed    = "failed"
	Retry     = "retry"
	Ignored   = "ignored"
	Refused   = "refused"
	Skipped   = "skipped"
)

// Event is one log line. Every field is a name, a count or an error.
type Event struct {
	Scope string
	Phase string
	// Job and Step are names from a workflow; Uses is the action name.
	Job, Step, Uses string
	Layer, Try      int
	Status          string
	Duration        time.Duration
	Err             error
}

type Logger struct {
	log  *slog.Logger
	mask *secret.Masker
}

// New logs to w. mask may be shared with the rest of the job.
func New(w io.Writer, jobID string, attempt int, mask *secret.Masker) *Logger {
	log := slog.New(slog.NewJSONHandler(w, nil))
	if jobID != "" {
		log = log.With("job_id", mask.String(jobID), "attempt", attempt)
	}
	return &Logger{log: log, mask: mask}
}

// Log writes e. A nil Logger discards it.
func (l *Logger) Log(e Event) {
	if l == nil {
		return
	}
	var attrs []slog.Attr
	str := func(k, v string) {
		if v != "" {
			attrs = append(attrs, slog.String(k, l.mask.String(v)))
		}
	}
	str("scope", e.Scope)
	str("job", e.Job)
	str("step", e.Step)
	str("uses", e.Uses)
	str("status", e.Status)
	if e.Layer != 0 {
		attrs = append(attrs, slog.Int("layer", e.Layer))
	}
	if e.Try != 0 {
		attrs = append(attrs, slog.Int("try", e.Try))
	}
	if e.Duration != 0 {
		attrs = append(attrs, slog.Int64("duration_ms", e.Duration.Milliseconds()))
	}
	level := slog.LevelInfo
	if e.Err != nil {
		str("error", e.Err.Error())
		level = slog.LevelError
	}
	l.log.LogAttrs(context.Background(), level, l.mask.String(e.Phase), attrs...)
}
