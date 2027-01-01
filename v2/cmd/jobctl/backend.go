package main

import (
	"encoding/json"
	"errors"
	"os"
)

// backend is what the real backend and release system would hold for one agent.
type backend struct {
	Tenant      string `json:"tenant"`
	Group       string `json:"group"`
	AgentID     string `json:"agent_id"`
	TrustDomain string `json:"trust_domain"`

	// Jobs and results.
	SignSeed      []byte `json:"sign_seed"`
	AgentEncPub   []byte `json:"agent_enc_public"`
	AgentSignPub  []byte `json:"agent_sign_public"`
	ResultPrivate []byte `json:"result_private"`

	// Collector configuration.
	ConfigSeed []byte `json:"config_seed"`
	// Releases. The release key is not the job key.
	ReleaseSeed   []byte `json:"release_seed"`
	UpdaterEncPub []byte `json:"updater_enc_public"`

	// Test hub (jobctl serve-hub): the key that signs enrolment tokens and the
	// offline key that signs key sets. Absent in files written before stream C.
	EnrolSeed   []byte `json:"enrol_seed,omitempty"`
	OfflineSeed []byte `json:"offline_seed,omitempty"`

	// The test CA, PEM. It issued the agent and server certificates.
	CACert []byte `json:"ca_cert"`
	CAKey  []byte `json:"ca_key"`
}

// Key ids of the test keys.
const (
	jobKeyID        = "job-test"
	encKeyID        = "e-test"
	resultKeyID     = "r-test"
	configKeyID     = "config-test"
	releaseKeyID    = "release-test"
	updaterEncKeyID = "u-test"
)

func loadBackend(path string) (backend, error) {
	var b backend
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &b)
	}
	return b, err
}

// writeNew creates a private file and never overwrites one.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// Restrict the file before the keys are in it.
	err = restrict(path)
	if err == nil {
		_, err = f.Write(data)
	}
	return errors.Join(err, f.Close())
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeNew(path, append(data, '\n'))
}
