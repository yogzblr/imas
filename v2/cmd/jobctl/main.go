// Command jobctl is a test tool that stands in for the job backend. It is not
// installed on managed hosts.
package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/agent"
	"github.com/yogzblr/imas/v2/internal/envelope"
)

// backend is what the real backend would hold for one agent.
type backend struct {
	Tenant        string `json:"tenant"`
	AgentID       string `json:"agent_id"`
	SignSeed      []byte `json:"sign_seed"`
	AgentEncPub   []byte `json:"agent_enc_public"`
	AgentSignPub  []byte `json:"agent_sign_public"`
	ResultPrivate []byte `json:"result_private"`
}

const (
	jobKeyID    = "job-test"
	encKeyID    = "e-test"
	resultKeyID = "r-test"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "jobctl:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: jobctl init|job|result [flags]")
	}
	switch args[0] {
	case "init":
		return initKeys(args[1:])
	case "job":
		return job(args[1:])
	case "result":
		return result(args[1:])
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func initKeys(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dir := fs.String("dir", ".", "where to write agent.json and backend.json")
	tenant := fs.String("tenant", "acme", "tenant id")
	id := fs.String("agent", "a-test0001", "agent id")
	allow := fs.String("allow", "shell", "comma-separated actions the agent may run")
	if err := fs.Parse(args); err != nil {
		return err
	}
	abs, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	jobPub, jobPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	agentPub, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	enc, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	res, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return err
	}
	if err := write(filepath.Join(abs, "agent.json"), agent.Config{
		Tenant: *tenant, AgentID: *id,
		JobKeys:        map[string][]byte{jobKeyID: jobPub},
		EncKeys:        map[string][]byte{encKeyID: enc.Bytes()},
		SignSeed:       agentPriv.Seed(),
		AllowedActions: strings.Split(*allow, ","),
		StateDir:       filepath.Join(abs, "state"),
	}); err != nil {
		return err
	}
	return write(filepath.Join(abs, "backend.json"), backend{
		Tenant: *tenant, AgentID: *id, SignSeed: jobPriv.Seed(),
		AgentEncPub: enc.PublicKey().Bytes(), AgentSignPub: agentPub, ResultPrivate: res.Bytes(),
	})
}

func job(args []string) error {
	fs := flag.NewFlagSet("job", flag.ContinueOnError)
	keys := fs.String("backend", "backend.json", "backend keys")
	command := fs.String("command", "", "shell command")
	timeout := fs.Int("timeout", 60, "seconds")
	runAs := fs.String("run-as", "", "local user to run as")
	out := fs.String("out", "job.json", "file to write")
	if err := fs.Parse(args); err != nil {
		return err
	}
	b, err := load(*keys)
	if err != nil {
		return err
	}
	resultKey, err := ecdh.X25519().NewPrivateKey(b.ResultPrivate)
	if err != nil {
		return err
	}
	with, err := json.Marshal(map[string]string{"command": *command})
	if err != nil {
		return err
	}
	payload, err := json.Marshal(actions.Request{Action: "shell", With: with})
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	j := envelope.Job{
		JobID:   "j-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(random(17))),
		Attempt: 1, Lane: "executor", Type: "appdeploy", EnvelopeVersion: 1,
		Tenant: b.Tenant, AgentID: b.AgentID,
		ResultKey: envelope.PublicKey{KeyID: resultKeyID, Public: resultKey.PublicKey().Bytes()},
		Limits:    envelope.Limits{TimeoutSeconds: *timeout},
		NotBefore: now.Add(-time.Minute), Expires: now.Add(12 * time.Hour),
		KeyID: jobKeyID, Version: 1,
	}
	if *runAs != "" {
		j.Policy.RunAs = runAs
	}
	record, err := envelope.SealJob(j, encKeyID, b.AgentEncPub, payload, ed25519.NewKeyFromSeed(b.SignSeed))
	if err != nil {
		return err
	}
	return os.WriteFile(*out, record, 0o600)
}

func result(args []string) error {
	fs := flag.NewFlagSet("result", flag.ContinueOnError)
	keys := fs.String("backend", "backend.json", "backend keys")
	in := fs.String("in", "result.json", "job-result.v1 record")
	if err := fs.Parse(args); err != nil {
		return err
	}
	b, err := load(*keys)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	r, body, err := envelope.OpenResult(data, b.AgentSignPub, b.ResultPrivate)
	if err != nil {
		return err
	}
	view, err := json.MarshalIndent(map[string]any{
		"job_id": r.JobID, "status": r.Status, "reason": r.Reason,
		"exit_code": r.ExitCode, "body": json.RawMessage(body),
	}, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(view))
	return nil
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func load(path string) (backend, error) {
	var b backend
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &b)
	}
	return b, err
}

// write creates a key file and never overwrites one.
func write(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}
