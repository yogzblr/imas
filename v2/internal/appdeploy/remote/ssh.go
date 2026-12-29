package remote

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

// sshArgs is the "with" block of the ssh action.
type sshArgs struct {
	Hosts         hostList   `json:"hosts"`
	Command       string     `json:"command"`
	User          string     `json:"user"`
	Key           string     `json:"key"`
	Password      string     `json:"password"`
	PushKey       pushKey    `json:"push_key"`
	Parallel      *bool      `json:"parallel"`
	Timeout       duration   `json:"timeout"`
	Upload        *uploadArg `json:"upload"`
	StrictHostKey *bool      `json:"strict_host_key"`
	KnownHosts    string     `json:"known_hosts"`
	Become        *becomeSSH `json:"become"`
}

type uploadArg struct {
	Src  string `json:"src"`
	Dest string `json:"dest"`
	Mode string `json:"mode"`
}

// pushKey is "push_key": true (install the public key of "key"), or the path
// of another key whose public half is installed.
type pushKey struct {
	On   bool
	Path string
}

func (p *pushKey) UnmarshalJSON(data []byte) error {
	var b bool
	if json.Unmarshal(data, &b) == nil {
		p.On = b
		return nil
	}
	var s string
	if json.Unmarshal(data, &s) != nil {
		return errors.New("push_key must be true, false or a key path")
	}
	p.On, p.Path = s != "", s
	return nil
}

func yes(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}

type sshAction struct{}

func (sshAction) Check(with map[string]any) error {
	if err := registry.CheckKeys(with, sshArgs{}); err != nil {
		return err
	}
	if err := requireKeys(with, "hosts"); err != nil {
		return err
	}
	if with["command"] == nil && with["upload"] == nil {
		return errors.New("one of command and upload is needed")
	}
	if b, ok := with["become"].(map[string]any); ok {
		var bb becomeSSH
		if m, ok := b["method"].(string); ok && !isTemplate(m) {
			bb = becomeSSH{Enabled: true, Method: m}
			if err := bb.validate(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (sshAction) Run(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	var a sshArgs
	if err := registry.Decode(with, &a); err != nil {
		return registry.Output{}, fail(env, "ssh", "", err)
	}
	if a.Become != nil {
		addSecrets(env.Mask, a.Become.Password)
	}
	addSecrets(env.Mask, a.Password)
	if len(a.Hosts) == 0 {
		return registry.Output{}, fail(env, "ssh", "", "no hosts")
	}
	if a.Command == "" && a.Upload == nil {
		return registry.Output{}, fail(env, "ssh", "", "one of command and upload is needed")
	}
	if err := a.Become.validate(); err != nil {
		return registry.Output{}, fail(env, "ssh", "", err)
	}
	if a.User == "" {
		a.User = "root"
	}
	cfg, err := a.clientConfig(env)
	if err != nil {
		return registry.Output{}, fail(env, "ssh", "", err)
	}
	rs, err := forEachHosts(ctx, a.Hosts, yes(a.Parallel, true), func(ctx context.Context, host string) (hostResult, error) {
		return a.runHost(ctx, env, cfg, host)
	})
	if err != nil {
		return output(rs), env.Mask.Error(err)
	}
	return output(rs), nil
}

// sshSetup is what is the same for every host.
type sshSetup struct {
	auth       []ssh.AuthMethod
	hostKey    ssh.HostKeyCallback
	knownFiles []string // empty when host keys are not checked
	pubKey     ssh.PublicKey
}

func (a *sshArgs) clientConfig(env registry.Env) (*sshSetup, error) {
	s := &sshSetup{}
	var signer ssh.Signer
	if a.Key != "" {
		var err error
		if signer, err = loadSigner(env, a.Key); err != nil {
			return nil, err
		}
		s.auth = append(s.auth, ssh.PublicKeys(signer))
	}
	if a.Password != "" {
		s.auth = append(s.auth, ssh.Password(a.Password))
	}
	if len(s.auth) == 0 {
		return nil, errors.New("a key or a password is needed")
	}
	if a.PushKey.On {
		switch {
		case a.PushKey.Path != "":
			sg, err := loadSigner(env, a.PushKey.Path)
			if err != nil {
				return nil, err
			}
			s.pubKey = sg.PublicKey()
		case signer != nil:
			s.pubKey = signer.PublicKey()
		default:
			return nil, errors.New("push_key needs a key")
		}
	}
	if yes(a.StrictHostKey, true) {
		files := []string{a.KnownHosts}
		if a.KnownHosts == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, errors.New("known_hosts is not set and there is no home directory")
			}
			files = []string{filepath.Join(home, ".ssh", "known_hosts")}
		} else {
			files[0] = rel(env.ManifestDir, a.KnownHosts)
		}
		cb, err := knownhosts.New(files...)
		if err != nil {
			return nil, errors.New("known_hosts cannot be read (host keys are checked unless strict_host_key is false)")
		}
		s.hostKey, s.knownFiles = cb, files
	} else {
		s.hostKey = ssh.InsecureIgnoreHostKey() //nolint:gosec // documented opt-out
	}
	return s, nil
}

// rel resolves a path from a workflow against the manifest directory.
func rel(base, p string) string {
	if filepath.IsAbs(p) || base == "" {
		return p
	}
	return filepath.Join(base, p)
}

// loadSigner reads a private key from PEM text (detected by "-----BEGIN"), kept
// in memory, or from a path. A key with a passphrase is not supported.
func loadSigner(env registry.Env, key string) (ssh.Signer, error) {
	var pem []byte
	if strings.Contains(key, "-----BEGIN") {
		pem = []byte(key)
		addSecrets(env.Mask, key)
	} else {
		b, err := os.ReadFile(rel(env.ManifestDir, key))
		if err != nil {
			return nil, errors.New("the key file cannot be read")
		}
		pem = b
	}
	sg, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return nil, errors.New("the key cannot be parsed (a key with a passphrase is not supported)")
	}
	return sg, nil
}

func (a *sshArgs) runHost(ctx context.Context, env registry.Env, s *sshSetup, host string) (hostResult, error) {
	res := hostResult{Host: host}
	addr, err := hostAddr(host)
	if err != nil {
		return res, fail(env, "ssh", host, err)
	}
	client, err := s.dial(ctx, addr, a.User, a.Timeout.or(60*time.Second))
	if err != nil {
		return res, fail(env, "ssh", host, err)
	}
	defer client.Close()

	// Ending ctx closes the connection, which ends every session on it.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			client.Close()
		case <-stop:
		}
	}()
	ctxErr := func(err error) error {
		if ctx.Err() != nil {
			return fail(env, "ssh", host, "stopped: "+ctx.Err().Error())
		}
		return fail(env, "ssh", host, err)
	}

	if s.pubKey != nil {
		if err := installKey(client, s.pubKey); err != nil {
			return res, ctxErr(err)
		}
	}
	if a.Upload != nil {
		src, err := uploadSource(env, a.Upload.Src)
		if err != nil {
			return res, fail(env, "ssh", host, err)
		}
		if err := upload(client, src, a.Upload.Dest, a.Upload.Mode); err != nil {
			return res, ctxErr(err)
		}
	}
	if a.Command == "" {
		return res, nil
	}
	line, stdin, err := a.Become.wrap(a.User, a.Command)
	if err != nil {
		return res, fail(env, "ssh", host, err)
	}
	out, errOut := &capBuffer{}, &capBuffer{}
	code, err := runSession(client, line, stdin, out, errOut)
	res.Stdout, res.ExitCode = out.String(), code
	if err != nil {
		return res, ctxErr(err)
	}
	if code != 0 {
		detail := fmt.Sprintf("command exited with status %d", code)
		if t := tail(errOut.String(), 500); t != "" {
			detail += ": " + t
		}
		return res, fail(env, "ssh", host, detail)
	}
	return res, nil
}

func hostAddr(host string) (string, error) {
	if host == "" || strings.ContainsAny(host, " \t/") {
		return "", errors.New("the host is not valid")
	}
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host, nil
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), "22"), nil
}

// dial connects and checks the host key. When known_hosts holds the host under
// another key type than the one the server offers first, it asks again for the
// types that are known; the key is still verified.
func (s *sshSetup) dial(ctx context.Context, addr, user string, timeout time.Duration) (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{User: user, Auth: s.auth, HostKeyCallback: s.hostKey, Timeout: timeout}
	c, err := dialOnce(ctx, addr, cfg, timeout)
	var ke *knownhosts.KeyError
	if errors.As(err, &ke) && len(ke.Want) > 0 {
		var algs []string
		for _, w := range ke.Want {
			algs = append(algs, algorithmsFor(w.Key.Type())...)
		}
		cfg.HostKeyAlgorithms = algs
		c, err = dialOnce(ctx, addr, cfg, timeout)
	}
	if err != nil {
		return nil, classify(err)
	}
	return c, nil
}

func algorithmsFor(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{keyType}
}

// classify gives host key and authentication failures a stable, plain text.
func classify(err error) error {
	var ke *knownhosts.KeyError
	switch {
	case errors.As(err, &ke) && len(ke.Want) > 0:
		return errors.New("the host key does not match known_hosts")
	case errors.As(err, &ke):
		return errors.New("the host is not in known_hosts")
	case strings.Contains(err.Error(), "unable to authenticate"):
		return errors.New("authentication failed")
	}
	return err
}

func dialOnce(ctx context.Context, addr string, cfg *ssh.ClientConfig, timeout time.Duration) (*ssh.Client, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// The deadline covers the handshake only.
	_ = conn.SetDeadline(time.Now().Add(timeout))
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(sc, chans, reqs), nil
}

// runSession runs line on a new session. The exit code is returned with a nil
// error for a command that ran and failed.
func runSession(client *ssh.Client, line, stdin string, stdout, stderr *capBuffer) (int, error) {
	sess, err := client.NewSession()
	if err != nil {
		return -1, err
	}
	defer sess.Close()
	sess.Stdout, sess.Stderr = stdout, stderr
	if stdin != "" {
		sess.Stdin = strings.NewReader(stdin)
	}
	err = sess.Run(line)
	var exit *ssh.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &exit):
		return exit.ExitStatus(), nil
	}
	return -1, err
}

// installKey adds the public key to authorized_keys unless it is there.
func installKey(client *ssh.Client, pub ssh.PublicKey) error {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	q := shellQuote(line)
	cmd := "umask 077 && mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && " +
		"(grep -qxF " + q + " ~/.ssh/authorized_keys || printf '%s\\n' " + q + " >> ~/.ssh/authorized_keys)"
	out, errOut := &capBuffer{}, &capBuffer{}
	code, err := runSession(client, cmd, "", out, errOut)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("push_key failed with status %d", code)
	}
	return nil
}
