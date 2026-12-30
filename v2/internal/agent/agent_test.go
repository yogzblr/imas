//go:build !windows

package agent

import (
	"strings"
	"testing"
	"time"

	_ "github.com/yogzblr/imas/v2/internal/actions/gossx"
	_ "github.com/yogzblr/imas/v2/internal/actions/httpx"
	_ "github.com/yogzblr/imas/v2/internal/actions/sqlx"
	_ "github.com/yogzblr/imas/v2/internal/appdeploy"
	"github.com/yogzblr/imas/v2/internal/envelope"
)

func TestRunAndReplay(t *testing.T) {
	f := newFixture(t)
	rec := f.record(t, echo)
	out, err := f.run(rec)
	if err != nil {
		t.Fatal(err)
	}
	r, resp := f.open(t, out)
	if r.Status != "failed" || r.ExitCode != 3 || resp.Stdout != "hello\n" || resp.Stderr != "oops\n" {
		t.Fatalf("unexpected result %+v %+v", r, resp)
	}
	if strings.Contains(string(rec), "echo") || strings.Contains(string(out), "hello") {
		t.Fatal("clear text in a record")
	}
	if _, err := f.run(rec); err == nil || f.ran != 1 {
		t.Fatalf("replay: err=%v ran=%d", err, f.ran)
	}
}

func TestRefused(t *testing.T) {
	cases := map[string]func(*fixture, []byte) []byte{
		"changed field": func(_ *fixture, r []byte) []byte {
			return []byte(strings.Replace(string(r), `"timeout_seconds":5`, `"timeout_seconds":6`, 1))
		},
		"added field":   func(_ *fixture, r []byte) []byte { return append([]byte(`{"extra":1,`), r[1:]...) },
		"duplicate key": func(_ *fixture, r []byte) []byte { return append([]byte(`{"tenant":"acme",`), r[1:]...) },
		"other agent":   func(f *fixture, r []byte) []byte { f.c.AgentID = "a-2"; return r },
		"unknown key":   func(f *fixture, r []byte) []byte { f.c.JobKeys = nil; return r },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := mutate(f, f.record(t, echo))
			if _, err := f.run(rec); err == nil || f.ran != 0 {
				t.Fatalf("err=%v ran=%d", err, f.ran)
			}
		})
	}
	t.Run("expired", func(t *testing.T) {
		f := newFixture(t)
		f.job.Expires = time.Now().Add(-time.Second).UTC().Truncate(time.Second)
		if _, err := f.run(f.record(t, echo)); err == nil || f.ran != 0 {
			t.Fatalf("err=%v", err)
		}
	})
}

func TestFailsClosed(t *testing.T) {
	user := "no-such-user-imas"
	for name, set := range map[string]func(*fixture){
		"run_as":      func(f *fixture) { f.job.Policy.RunAs = &user },
		"not allowed": func(f *fixture) { f.c.AllowedActions = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			set(f)
			out, err := f.run(f.record(t, echo))
			if err != nil {
				t.Fatal(err)
			}
			if r, _ := f.open(t, out); r.Status != "failed" || f.ran != 0 {
				t.Fatalf("status=%s ran=%d", r.Status, f.ran)
			}
		})
	}
}

func TestBinaryOutputStillFits(t *testing.T) {
	f := newFixture(t)
	out, err := f.run(f.record(t, `{"action":"shell","with":{"command":"head -c 2000000 /dev/zero"}}`))
	if err != nil {
		t.Fatal(err)
	}
	r, resp := f.open(t, out)
	if r.Status != "succeeded" || !r.Truncated || resp.Stdout == "" || len(out) > envelope.MaxRecord {
		t.Fatalf("status=%s truncated=%v size=%d", r.Status, r.Truncated, len(out))
	}
}

func TestLaneRules(t *testing.T) {
	target := &envelope.Target{JobID: "j-abcdefgh00000000", Attempt: 1}
	for name, set := range map[string]func(*envelope.Job){
		"cancel on the executor lane": func(j *envelope.Job) { j.Type, j.Target = "cancel", target },
		"action on the control lane":  func(j *envelope.Job) { j.Lane = "control" },
		"cancel without target":       func(j *envelope.Job) { j.Lane, j.Type = "control", "cancel" },
		"action with target":          func(j *envelope.Job) { j.Target = target },
		"unknown type":                func(j *envelope.Job) { j.Type = "place-key" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			set(&f.job)
			if _, err := f.run(f.record(t, echo)); err == nil || f.ran != 0 {
				t.Fatalf("err=%v ran=%d", err, f.ran)
			}
		})
	}
}
