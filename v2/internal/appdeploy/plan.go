package appdeploy

import (
	"context"
	"errors"
	"fmt"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/joblog"
)

// plan walks the workflow without running a step: it lists layers, jobs and
// steps with their retries, and asks the actions that can (helm, kube-apply) to
// show what they would change. A step whose "with" needs an output of an
// earlier step cannot be rendered; it is listed with a note.
func (e *engine) plan(ctx context.Context) (*Report, error) {
	e.newReport()
	for _, layer := range e.layers {
		for _, j := range layer {
			for i := range j.Steps {
				if err := ctx.Err(); err != nil {
					return e.rep, errors.New("appdeploy: stopped")
				}
				s := &j.Steps[i]
				text := e.planStep(ctx, s)
				e.set(j, s, func(r *StepReport) {
					r.Status = stPlanned
					r.Plan = text
				})
				e.o.Log.Log(joblog.Event{Scope: joblog.ScopeStep, Phase: "planned", Job: j.Name, Step: s.Name, Uses: s.Uses})
			}
		}
	}
	return e.rep, nil
}

func (e *engine) planStep(ctx context.Context, s *Step) string {
	a, err := registry.Get(s.Uses, e.o.Allowed)
	if err != nil {
		return e.o.Mask.String(err.Error())
	}
	pl, ok := a.(registry.Planner)
	if !ok {
		return ""
	}
	with, err := e.renderWith(s.With)
	if err != nil {
		return "not shown: the step's with needs a value that exists only when the workflow runs"
	}
	text, err := pl.Plan(ctx, e.reg, with)
	if err != nil {
		return e.o.Mask.String(fmt.Sprintf("plan failed: %v", err))
	}
	// Diffs may hold secret values.
	return e.o.Mask.String(text)
}
