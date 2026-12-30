package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/yogzblr/imas/v2/internal/envelope"
	"github.com/yogzblr/imas/v2/internal/payload"
	"github.com/yogzblr/imas/v2/schemas"
)

func init() {
	register("job", "(-spec f | -command c) [-secret name=@file] [-identity f] [-fault f] [-out job.json]", job)
}

// spec is an editable description of one job.
type spec struct {
	Type           string         `yaml:"type"`
	TimeoutSeconds int            `yaml:"timeout_seconds"`
	RunAs          string         `yaml:"run_as"`
	Target         *specTarget    `yaml:"target"`
	Payload        map[string]any `yaml:"payload"`
	// BundleDir, for appdeploy, is packed into payload.bundle.inline with its
	// SHA-256. It is relative to the spec file.
	BundleDir string `yaml:"bundle_dir"`
}

type specTarget struct {
	JobID   string `yaml:"job_id"`
	Attempt int    `yaml:"attempt"`
}

// faults are the bad jobs tests need. The agent must run none of them.
var faults = []string{"tampered", "expired", "wrong-agent", "unknown-key"}

func job(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("job", flag.ContinueOnError)
	keys := fs.String("backend", "backend.json", "backend keys")
	specFile := fs.String("spec", "", "job spec (YAML)")
	command := fs.String("command", "", "shell command, instead of -spec")
	timeout := fs.Int("timeout", 0, "seconds; overrides the spec (default 60)")
	runAs := fs.String("run-as", "", "local user to run as; overrides the spec")
	target := fs.String("target", "", "job id to cancel; overrides the spec")
	fault := fs.String("fault", "", "write a bad job: "+strings.Join(faults, ", "))
	out := fs.String("out", "job.json", "file to write")
	var secrets, identities list
	fs.Var(&secrets, "secret", "appdeploy secret as name=@file; age and SOPS files are decrypted")
	fs.Var(&identities, "identity", "age identity file")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	if (*specFile == "") == (*command == "") {
		return errors.New("give exactly one of -spec and -command")
	}
	s := spec{Type: envelope.TypeAction, Payload: map[string]any{"action": "shell", "with": map[string]any{"command": *command}}}
	if *specFile != "" {
		var err error
		if s, err = loadSpec(*specFile); err != nil {
			return err
		}
	}
	if *timeout != 0 {
		s.TimeoutSeconds = *timeout
	}
	if s.TimeoutSeconds == 0 {
		s.TimeoutSeconds = 60
	}
	if *runAs != "" {
		s.RunAs = *runAs
	}
	if *target != "" {
		s.Target = &specTarget{JobID: *target, Attempt: 1}
	}
	if s.BundleDir != "" {
		if s.Type != envelope.TypeAppDeploy {
			return errors.New("bundle_dir is only for appdeploy")
		}
		data, sha, err := buildBundle(filepath.Join(filepath.Dir(*specFile), s.BundleDir))
		if err != nil {
			return err
		}
		if s.Payload == nil {
			s.Payload = map[string]any{}
		}
		s.Payload["bundle"] = map[string]any{"inline": base64.StdEncoding.EncodeToString(data)}
		s.Payload["sha256"] = sha
	}
	if len(secrets) > 0 {
		if s.Type != envelope.TypeAppDeploy {
			return errors.New("-secret is only for appdeploy")
		}
		if err := addSecrets(&s, secrets, identities); err != nil {
			return err
		}
	}
	plain, err := json.Marshal(s.Payload)
	if err != nil {
		return fmt.Errorf("payload: %w", err)
	}
	if err := validate(s.Type, plain); err != nil {
		return err
	}
	b, err := loadBackend(*keys)
	if err != nil {
		return err
	}
	record, jobID, err := seal(b, s, plain, *fault)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, record, 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, jobID)
	return err
}

func loadSpec(path string) (spec, error) {
	var s spec
	data, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func validate(jobType string, plain []byte) error {
	switch jobType {
	case envelope.TypeAction:
		// jobctl has no allowlist: any action the schema knows may be written.
		_, err := payload.Request(jobType, plain, payload.Actions())
		return err
	case envelope.TypeAppDeploy:
		return schemas.Validate(schemas.AppDeploy, plain)
	case envelope.TypeCancel:
		return schemas.Validate(schemas.Cancel, plain)
	}
	return fmt.Errorf("unknown job type %q", jobType)
}

func seal(b backend, s spec, plain []byte, fault string) (record []byte, jobID string, err error) {
	resultKey, err := ecdh.X25519().NewPrivateKey(b.ResultPrivate)
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC().Truncate(time.Second)
	j := envelope.Job{
		JobID:   "j-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(random(17))),
		Attempt: 1, Lane: envelope.LaneExecutor, Type: s.Type, EnvelopeVersion: 1,
		Tenant: b.Tenant, AgentID: b.AgentID,
		ResultKey: envelope.PublicKey{KeyID: resultKeyID, Public: resultKey.PublicKey().Bytes()},
		Limits:    envelope.Limits{TimeoutSeconds: s.TimeoutSeconds},
		NotBefore: now.Add(-time.Minute), Expires: now.Add(12 * time.Hour),
		KeyID: jobKeyID, Version: 1,
	}
	if s.Type == envelope.TypeCancel {
		j.Lane = envelope.LaneControl
	}
	if s.Target != nil {
		j.Target = &envelope.Target{JobID: s.Target.JobID, Attempt: s.Target.Attempt}
	}
	if err := envelope.CheckLane(j); err != nil {
		return nil, "", err
	}
	if s.RunAs != "" {
		j.Policy.RunAs = &s.RunAs
	}
	seed := b.SignSeed
	switch fault {
	case "", "tampered":
	case "expired":
		j.NotBefore, j.Expires = now.Add(-2*time.Hour), now.Add(-time.Hour)
	case "wrong-agent":
		j.AgentID += "-other"
	case "unknown-key":
		j.KeyID, seed = "job-unknown", random(ed25519.SeedSize)
	default:
		return nil, "", fmt.Errorf("unknown fault %q", fault)
	}
	record, err = envelope.SealJob(j, encKeyID, b.AgentEncPub, plain, ed25519.NewKeyFromSeed(seed))
	if err != nil || fault != "tampered" {
		return record, j.JobID, err
	}
	// Change a signed field and keep the signature.
	var changed envelope.Job
	if err := json.Unmarshal(record, &changed); err != nil {
		return nil, "", err
	}
	changed.Limits.TimeoutSeconds++
	record, err = json.Marshal(changed)
	return record, j.JobID, err
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
