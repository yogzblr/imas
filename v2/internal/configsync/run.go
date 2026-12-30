package configsync

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/lock"
	"github.com/yogzblr/imas/v2/internal/secret"
	"github.com/yogzblr/imas/v2/internal/settings"
)

const (
	defaultPoll = 60 * time.Second
	maxBackoff  = 15 * time.Minute
)

// Run is the sync loop that "agent serve" calls. It returns only when ctx ends
// or the settings cannot be used; a failed poll or apply is not a reason to
// return. It runs outside the job lanes and takes cfg.LockFile shared around
// each apply.
func Run(ctx context.Context, cfg settings.ConfigSync) error {
	s, err := newSyncer(cfg)
	if err != nil {
		return err
	}
	return s.loop(ctx)
}

// CheckSettings reports why cfg cannot be used, or nil.
func CheckSettings(cfg settings.ConfigSync) error {
	if len(cfg.Collectors) == 0 {
		return errors.New("configsync: no collectors are configured")
	}
	if cfg.Tenant == "" || cfg.Group == "" || cfg.AgentID == "" || cfg.StateDir == "" {
		return errors.New("configsync: tenant, group, agent_id and state_dir are required")
	}
	if len(cfg.Sync.ConfigKeys) == 0 {
		return errors.New("configsync: no config_keys: nothing could be verified")
	}
	for name, c := range cfg.Collectors {
		if !slices.Contains(CollectorNames, name) {
			return fmt.Errorf("configsync: unknown collector %q", name)
		}
		if c.ConfigDir == "" || !validStep(c.Validate) || !validStep(c.Health) {
			return fmt.Errorf("configsync: collector %s needs config_dir, validate and health (a command or a url each)", name)
		}
		if (c.Reload == nil) == (c.Restart == nil) {
			return fmt.Errorf("configsync: collector %s needs exactly one of reload and restart", name)
		}
		for _, st := range []*settings.Step{c.Reload, c.Restart} {
			if st != nil && !validStep(*st) {
				return fmt.Errorf("configsync: collector %s: reload and restart need a command or a url", name)
			}
		}
	}
	return nil
}

type syncer struct {
	cfg       settings.ConfigSync
	names     []string // installed collectors, in apply order
	client    *http.Client
	url       string
	log       *joblog.Logger
	now       func() time.Time
	start     time.Time
	st        *State
	rejection string // why the last response was refused
}

func newSyncer(cfg settings.ConfigSync) (*syncer, error) {
	if err := CheckSettings(cfg); err != nil {
		return nil, err
	}
	client, err := newClient(cfg.Sync)
	if err != nil {
		return nil, err
	}
	st, err := loadState(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	s := &syncer{
		cfg: cfg, client: client, now: time.Now, start: time.Now(), st: st,
		url: strings.TrimRight(cfg.Sync.URL, "/") + "/v1/agent/sync",
		log: joblog.New(os.Stderr, "", 0, &secret.Masker{}),
	}
	for _, n := range CollectorNames {
		if _, ok := cfg.Collectors[n]; ok {
			s.names = append(s.names, n)
		}
	}
	return s, nil
}

// newClient trusts only the configured CA and presents the agent's certificate.
// It follows no redirects.
func newClient(c settings.Sync) (*http.Client, error) {
	ca, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("configsync: %s holds no certificate", c.CAFile)
	}
	if _, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile); err != nil {
		return nil, fmt.Errorf("configsync: client certificate: %w", err)
	}
	if !strings.HasPrefix(c.URL, "https://") {
		return nil, errors.New("configsync: sync url must be https")
	}
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
				// Read again per handshake, so a renewed certificate is used
				// without a restart.
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
					return &cert, err
				},
			},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func (s *syncer) pollEvery() time.Duration {
	if s.cfg.Sync.PollSeconds > 0 {
		return time.Duration(s.cfg.Sync.PollSeconds) * time.Second
	}
	return defaultPoll
}

// jitter adds up to 10%.
func jitter(d time.Duration) time.Duration {
	return d + time.Duration(rand.Int64N(int64(d)/10+1))
}

func (s *syncer) loop(ctx context.Context) error {
	if err := s.recoverAll(ctx); err != nil {
		s.logf(joblog.Failed, "", err)
	}
	// A random first delay spreads a fleet that started together.
	delay := time.Duration(rand.Int64N(int64(s.pollEvery())))
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
		applied, err := s.once(ctx)
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil:
			// The server did not answer as agreed: back off.
			s.logf(joblog.Failed, "poll", err)
			failures++
			delay = s.pollEvery()
			for i := 1; i < failures && delay < maxBackoff; i++ {
				delay *= 2
			}
			delay = jitter(min(delay, maxBackoff))
		case applied:
			failures = 0
			delay = 0 // poll once right after applying, to report
		default:
			failures = 0
			delay = jitter(s.pollEvery())
		}
	}
}

func (s *syncer) logf(phase, collector string, err error) {
	s.log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: phase, Step: "configsync:" + collector, Err: err})
}

// recoverAll undoes a switch that a crash interrupted. A collector recorded as
// "applying" had its new directory switched in but not shown healthy, so the
// last good one goes back and the collector is told to use it.
func (s *syncer) recoverAll(ctx context.Context) error {
	var errs []error
	for _, n := range s.names {
		c := s.cfg.Collectors[n]
		restored, err := recoverDir(c.ConfigDir)
		errs = append(errs, err)
		cs := s.st.Collectors[n]
		if cs.State == StateApplying {
			if _, err := os.Stat(lastGoodDir(c.ConfigDir)); err == nil {
				errs = append(errs, os.RemoveAll(c.ConfigDir))
				errs = append(errs, os.Rename(lastGoodDir(c.ConfigDir), c.ConfigDir))
				restored = true
			}
		}
		if restored {
			step, method := reloadStep(c)
			runStep(ctx, step, method, c.ConfigDir, nil, stepTimeout(c)) // best effort
		}
		if restored || cs.State == StateApplying {
			cs.State, cs.Reason = StateFailed, "interrupted; the last good set was put back"
			s.st.Collectors[n] = cs
			s.st.State = StateFailed
			errs = append(errs, s.st.save(s.cfg.StateDir))
		}
	}
	return errors.Join(errs...)
}

func (s *syncer) request(ctx context.Context) Request {
	req := Request{
		AgentID: s.cfg.AgentID, AgentVersion: s.cfg.AgentVersion, OS: runtime.GOOS,
		Clock:      s.now().UTC().Format(time.RFC3339),
		AgentStats: &AgentStats{UptimeS: int64(s.now().Sub(s.start).Seconds())},
		Collectors: slices.Clone(s.names), Hash: s.st.Hash, State: s.st.State,
		Reason:          s.rejection,
		CollectorStatus: map[string]CollectorStatus{},
	}
	for _, n := range s.names {
		cs := s.st.Collectors[n]
		_, err := probe(ctx, s.cfg.Collectors[n])
		cs.Health = healthOf(err)
		s.st.Collectors[n] = cs
		if cs.State == "" {
			cs.State = StateApplied
		}
		req.CollectorStatus[n] = CollectorStatus{State: cs.State, Health: cs.Health, LastGoodHash: cs.LastGoodHash, Reason: cs.Reason}
	}
	return req
}

// once polls the server and applies what it gets. applied is true when a new
// set was received and applied or tried. The error is for an exchange that did
// not go as the API says (back off); a refused or failed set is not an error
// here, it is reported in the next request.
func (s *syncer) once(ctx context.Context) (applied bool, err error) {
	body, err := json.Marshal(s.request(ctx))
	if err != nil {
		return false, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(hr)
	if err != nil {
		return false, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return false, nil
	case http.StatusOK:
	default:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return false, err
	}
	if len(data) > MaxResponseBytes {
		return false, errors.New("response is too large")
	}
	var r Response
	if err := json.Unmarshal(data, &r); err != nil {
		return false, errors.New("response is not valid JSON")
	}
	return s.handle(ctx, r)
}

// handle verifies a response and applies it.
func (s *syncer) handle(ctx context.Context, r Response) (bool, error) {
	set, err := Verifier{
		Tenant: s.cfg.Tenant, Group: s.cfg.Group, Keys: s.cfg.Sync.ConfigKeys,
		Installed: s.names, Now: s.now(), Seen: s.st,
	}.Verify(r)
	if err != nil {
		// Nothing is applied and the last good set stays.
		s.rejection = "rejected: " + detail(err.Error())
		if errors.Is(err, ErrExpired) {
			s.st.State = StateStale
			s.rejection = "expired manifest"
		} else {
			s.st.State = StateFailed
		}
		s.logf(joblog.Refused, "", errors.New(s.rejection))
		return false, s.st.save(s.cfg.StateDir)
	}
	s.rejection = ""
	// Every verified manifest counts, also one that changes no file.
	if err := s.st.remember(set); err != nil {
		return false, err
	}
	if set.Hash == s.st.Hash && s.st.State != StateFailed && s.st.State != StateStale {
		return false, s.st.save(s.cfg.StateDir) // the server resent what was already tried
	}
	// The hash says which set has been tried, so it is recorded only once every
	// collector has had it. Without it the server sends the set again.
	s.st.Hash, s.st.State = "", StateApplying
	if err := s.st.save(s.cfg.StateDir); err != nil {
		return false, err
	}

	// The updater takes this lock exclusively and must not swap the agent in
	// the middle of an apply.
	lk, err := lock.Shared(ctx, s.cfg.LockFile)
	if err != nil {
		return false, err
	}
	defer lk.Unlock()

	failed := false
	for _, n := range s.names {
		c := s.cfg.Collectors[n]
		old := s.st.Collectors[n]
		begin := func() error {
			cs := old
			cs.State = StateApplying
			s.st.Collectors[n] = cs
			return s.st.save(s.cfg.StateDir)
		}
		res := applyCollector(ctx, n, c, set.Files[n], set.Hash, begin)
		if res.State == StateFailed {
			failed = true
			res.LastGoodHash = old.LastGoodHash // still the last good one
			s.logf(joblog.Failed, n, errors.New(res.Reason))
		} else {
			s.logf(joblog.Completed, n, nil)
		}
		s.st.Collectors[n] = res
		if err := s.st.save(s.cfg.StateDir); err != nil {
			return true, err
		}
		if ctx.Err() != nil {
			return true, nil
		}
	}
	s.st.Hash, s.st.State = set.Hash, StateApplied
	if failed {
		s.st.State = StateFailed
	}
	return true, s.st.save(s.cfg.StateDir)
}
