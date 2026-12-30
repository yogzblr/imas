package agent

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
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
	runner    *Runner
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
	f.runner = NewRunner(f.c, f.executorF, nil)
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
	f.runner.Config, f.runner.Exec = f.c, f.executorF
	return f.runner.Handle(context.Background(), rec, "")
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

func targetOf(id string) *envelope.Target { return &envelope.Target{JobID: id, Attempt: 1} }
