//go:build !windows

package agent

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
	_ "github.com/yogzblr/imas/v2/internal/actions/gossx"
	_ "github.com/yogzblr/imas/v2/internal/actions/httpx"
	_ "github.com/yogzblr/imas/v2/internal/actions/sqlx"
	_ "github.com/yogzblr/imas/v2/internal/appdeploy"
	"github.com/yogzblr/imas/v2/internal/envelope"
)

type fixture struct {
	c         Config
	job       envelope.Job
	signer    ed25519.PrivateKey
	encPub    []byte
	resPriv   []byte
	agentPub  ed25519.PublicKey
	ran       int
	executorF Executor
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	jobPub, jobPriv, _ := ed25519.GenerateKey(rand.Reader)
	agentPub, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	enc, _ := ecdh.X25519().GenerateKey(rand.Reader)
	res, _ := ecdh.X25519().GenerateKey(rand.Reader)
	now := time.Now().UTC().Truncate(time.Second)
	f := &fixture{
		signer: jobPriv, encPub: enc.PublicKey().Bytes(), resPriv: res.Bytes(), agentPub: agentPub,
		c: Config{
			Tenant: "acme", AgentID: "a-1", JobKeys: map[string][]byte{"k": jobPub},
			EncKeys: map[string][]byte{"e": enc.Bytes()}, SignSeed: agentPriv.Seed(),
			AllowedActions: []string{"shell"}, StateDir: t.TempDir(),
		},
		job: envelope.Job{
			JobID: "j-abcdefgh12345678", Attempt: 1, Lane: "executor", Type: "action", EnvelopeVersion: 1,
			Tenant: "acme", AgentID: "a-1", ResultKey: envelope.PublicKey{KeyID: "r", Public: res.PublicKey().Bytes()},
			Limits: envelope.Limits{TimeoutSeconds: 5}, NotBefore: now.Add(-time.Minute),
			Expires: now.Add(time.Hour), KeyID: "k", Version: 1,
		},
	}
	// Runs the action in-process: the child process is covered by the
	// end-to-end test in cmd/agent.
	f.executorF = func(ctx context.Context, r actions.Request) (actions.Response, error) {
		f.ran++
		return actions.Run(ctx, r), nil
	}
	return f
}

func (f *fixture) record(t *testing.T, payload string) []byte {
	t.Helper()
	rec, err := envelope.SealJob(f.job, "e", f.encPub, []byte(payload), f.signer)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func (f *fixture) run(rec []byte) ([]byte, error) {
	return Run(context.Background(), f.c, rec, f.executorF, time.Now)
}

const echo = `{"action":"shell","with":{"command":"echo hello; echo oops >&2; exit 3"}}`

func (f *fixture) open(t *testing.T, data []byte) (envelope.Result, actions.Response) {
	t.Helper()
	r, body, err := envelope.OpenResult(data, f.agentPub, f.resPriv)
	if err != nil {
		t.Fatal(err)
	}
	var resp actions.Response
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	return r, resp
}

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
	user := "nobody"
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

// Stubs and unbuilt parts fail; none of them reports success.
func TestUnbuiltFails(t *testing.T) {
	sha := strings.Repeat("a", 64)
	for name, tc := range map[string]struct{ typ, payload string }{
		"http":      {"action", `{"action":"http","with":{"url":"https://example.invalid"}}`},
		"run_sql":   {"action", `{"action":"run_sql","with":{"dsn":"d","query":"q"}}`},
		"goss":      {"action", `{"action":"goss","with":{"gossfile":"x"}}`},
		"appdeploy": {"appdeploy", `{"mode":"run","bundle":{"inline":"eA=="},"sha256":"` + sha + `"}`},
		"cancel":    {"cancel", `{}`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.job.Type = tc.typ
			if tc.typ == "cancel" {
				f.job.Lane, f.job.Target = "control", &envelope.Target{JobID: "j-abcdefgh00000000", Attempt: 1}
			}
			f.c.AllowedActions = []string{"http", "run_sql", "goss", "appdeploy"}
			out, err := f.run(f.record(t, tc.payload))
			if err != nil {
				t.Fatal(err)
			}
			if r, resp := f.open(t, out); r.Status != "failed" || !strings.Contains(resp.Error, "not built") {
				t.Fatalf("status=%s error=%q", r.Status, resp.Error)
			}
		})
	}
}
