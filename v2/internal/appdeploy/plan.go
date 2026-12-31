package appdeploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/appdeploy/tmpl"
	"github.com/yogzblr/imas/v2/internal/joblog"
)

// plan walks the workflow without running a step: it lists layers, jobs and
// steps with their retries, and asks the actions that can (helm, kube-apply) to
// show what they would change. A step whose "with" needs an output of an
// earlier step cannot be rendered; it is listed with a note.
//
// A when that needs no output is decided here as it would be in a run, and a
// for_each over a parameter is listed once per item. What depends on an output
// is noted in the row's reason.
func (e *engine) plan(ctx context.Context) (*Report, error) {
	e.newReport()
	p := &planner{e: e, jobs: map[string]certainty{}, outputs: map[string]certainty{}}
	for _, layer := range e.layers {
		for _, j := range layer {
			if err := p.job(ctx, j); err != nil {
				return e.finish(), err
			}
		}
	}
	return e.finish(), nil
}

// certainty says whether a job will be skipped, or an output will be missing.
type certainty int

const (
	runs certainty = iota
	maySkip
	skips
)

type planner struct {
	e    *engine
	jobs map[string]certainty
	// outputs holds the output keys that are, or may be, left unset.
	outputs map[string]certainty
}

// decide evaluates a when if it can be before the run.
func (p *planner) decide(expr string, item map[string]any, itemKnown bool) (certainty, error) {
	if expr == "" {
		return runs, nil
	}
	if p.e.needsRun(expr) || (!itemKnown && p.e.render.HasDelimiters(expr)) {
		return maySkip, nil
	}
	ok, err := p.e.when(expr, item)
	if err != nil {
		return runs, err
	}
	if !ok {
		return skips, nil
	}
	return runs, nil
}

// needsRun says whether a template reads step outputs, which a plan does not
// have. It must not be rendered then: a test such as "is defined" would answer
// for an output that only looks unset.
func (e *engine) needsRun(s string) bool {
	return e.render.HasDelimiters(s) && tmpl.StepsRef.MatchString(s)
}

func (p *planner) job(ctx context.Context, j *Job) error {
	e := p.e
	cond, note := runs, ""
	for _, n := range j.Needs {
		switch p.jobs[n] {
		case skips:
			cond, note = skips, needReason(n)
		case maySkip:
			if cond == runs {
				cond, note = maySkip, fmt.Sprintf("needs job %q, and is skipped if that job is", n)
			}
		}
	}
	// A job that is skipped for what it needs never has its when read.
	if cond != skips {
		c, err := p.decide(j.When, nil, true)
		switch {
		case err != nil:
			return e.fail(j, &j.Steps[0], 0, 0, 0, fmt.Errorf("the job's %w", err))
		case c == skips:
			cond, note = skips, jobWhenFalse
		case c == maySkip:
			cond, note = maySkip, "the job's when is decided in the run"
		}
	}
	p.jobs[j.Name] = cond
	if cond == skips {
		e.skipJob(j, note)
		for i := range j.Steps {
			if k := j.Steps[i].Output; k != "" {
				p.outputs[k] = skips
				e.set(j, &j.Steps[i], 0, func(r *StepReport) { r.Reason += unsetNote(k) })
			}
		}
		return nil
	}
	for i := range j.Steps {
		if err := ctx.Err(); err != nil {
			return errors.New("appdeploy: stopped")
		}
		if err := p.step(ctx, j, &j.Steps[i], cond, note); err != nil {
			return err
		}
	}
	return nil
}

func unsetNote(output string) string {
	return fmt.Sprintf("; output %q is not set", output)
}

func (p *planner) step(ctx context.Context, j *Job, s *Step, jobCond certainty, jobNote string) error {
	e := p.e
	var list []any
	known := true // the items are known now
	if s.ForEach != "" {
		key := outputOf(s.ForEach)
		switch {
		case key != "" && p.outputs[key] == skips:
			reason := fmt.Sprintf(unsetListText, key)
			if s.Output != "" {
				p.outputs[s.Output] = skips
				reason += unsetNote(s.Output)
			}
			e.skipStep(j, s, 0, reason)
			return nil
		case key != "":
			known = false
			if s.Output != "" && p.outputs[key] == maySkip {
				p.outputs[s.Output] = maySkip
			}
		default:
			l, _, err := e.items(s.ForEach)
			if err != nil {
				return e.fail(j, s, 0, 0, 0, err)
			}
			if len(l) == 0 {
				e.skipStep(j, s, 0, emptyList)
				return nil
			}
			if err := e.expand(j, s, len(l)); err != nil {
				return e.fail(j, s, 0, 0, 0, err)
			}
			list = l
		}
	}
	n := 1
	if list != nil {
		n = len(list)
	}
	conds := make([]certainty, n)
	for i := range conds {
		var item map[string]any
		var shown string
		if list != nil {
			item = map[string]any{"item": list[i]}
			shown = e.itemText(list[i])
		}
		c, err := p.decide(s.When, item, s.ForEach == "" || list != nil)
		if err != nil {
			return e.fail(j, s, i, 0, 0, err)
		}
		conds[i] = c

		var notes []string
		if jobNote != "" {
			notes = append(notes, jobNote)
		}
		if !known {
			notes = append(notes, fmt.Sprintf("repeated once per item of %s, which is known in the run", s.ForEach))
			if key := outputOf(s.ForEach); p.outputs[key] == maySkip {
				notes = append(notes, fmt.Sprintf("skipped if the step that sets steps.%s is", key))
			}
		}
		if c == skips {
			reason := whenFalse
			if s.ForEach == "" && s.Output != "" {
				reason += unsetNote(s.Output)
			}
			e.skipStep(j, s, i, reason)
			e.set(j, s, i, func(r *StepReport) { r.Item = shown })
			continue
		}
		if c == maySkip {
			note := "when is decided in the run"
			if s.ForEach == "" && s.Output != "" {
				note += fmt.Sprintf("; if it is false, output %q is not set", s.Output)
			}
			notes = append(notes, note)
		}
		if jobCond == maySkip && s.Output != "" {
			notes = append(notes, fmt.Sprintf("if the job is skipped, output %q is not set", s.Output))
		}
		text := ""
		if known {
			text = e.planStep(ctx, s, item)
		} else if _, ok := e.planAction(s); ok {
			text = "not shown: the items exist only when the workflow runs"
		}
		e.set(j, s, i, func(r *StepReport) {
			r.Status, r.Plan, r.Item = stPlanned, text, shown
			r.Reason = joinNotes(notes)
		})
		e.o.Log.Log(joblog.Event{Scope: joblog.ScopeStep, Phase: "planned", Job: j.Name, Step: s.Name, Uses: s.Uses})
	}
	// A repeated step's output is a list even if every item is skipped, so
	// only its job or its source can leave it unset.
	switch {
	case s.Output == "":
	case s.ForEach == "" && conds[0] == skips:
		p.outputs[s.Output] = skips
	case s.ForEach == "" && conds[0] == maySkip, jobCond == maySkip:
		p.outputs[s.Output] = maySkip
	}
	return nil
}

func joinNotes(notes []string) string {
	out := ""
	for i, n := range slices.Compact(notes) {
		if i > 0 {
			out += "; "
		}
		out += n
	}
	return out
}

// itemText shows an item in a plan: masked, then cut.
func (e *engine) itemText(v any) string {
	s, ok := v.(string)
	if !ok {
		b, err := json.Marshal(v)
		if err != nil {
			return "(cannot be shown)"
		}
		s = string(b)
	}
	s = e.o.Mask.String(s)
	if len(s) > maxItemText {
		s = s[:maxItemText] + "..."
	}
	return s
}

// planAction returns the step's action if it can show a plan.
func (e *engine) planAction(s *Step) (registry.Planner, bool) {
	a, err := registry.Get(s.Uses, e.o.Allowed)
	if err != nil {
		return nil, false
	}
	pl, ok := a.(registry.Planner)
	return pl, ok
}

func (e *engine) planStep(ctx context.Context, s *Step, item map[string]any) string {
	pl, ok := e.planAction(s)
	if !ok {
		return ""
	}
	const later = "not shown: the step's with needs a value that exists only when the workflow runs"
	if e.anyString(s.With, e.needsRun) {
		return later
	}
	with, err := e.renderWith(s, item)
	if err != nil {
		return later
	}
	text, err := pl.Plan(ctx, e.reg, with)
	if err != nil {
		return e.o.Mask.String(fmt.Sprintf("plan failed: %v", err))
	}
	// Diffs may hold secret values.
	return e.o.Mask.String(text)
}

// anyString says whether f holds for a string, or a map key, anywhere in v.
func (e *engine) anyString(v any, f func(string) bool) bool {
	switch x := v.(type) {
	case string:
		return f(x)
	case map[string]any:
		for k, i := range x {
			if f(k) || e.anyString(i, f) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(x, func(i any) bool { return e.anyString(i, f) })
	}
	return false
}
