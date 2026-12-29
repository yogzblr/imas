package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// execFunc plays the remote shell. closed is closed when the client goes away.
type execFunc func(cmd string, stdin io.Reader, stdout, stderr io.Writer, closed <-chan struct{}) int

// fakeSSH is an in-process SSH server, so that the tests run the same on every
// platform and need no sshd.
type fakeSSH struct {
	t        *testing.T
	Addr     string
	HostKey  ssh.Signer
	Password string
	Auth     ssh.PublicKey
	Exec     execFunc
	Sessions chan struct{}

	mu   sync.Mutex
	cmds []string
}

func newKey(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	s, err := ssh.ParsePrivateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	return s, p
}

func startFakeSSH(t *testing.T, f *fakeSSH) *fakeSSH {
	t.Helper()
	f.t = t
	if f.HostKey == nil {
		f.HostKey, _ = newKey(t)
	}
	cfg := &ssh.ServerConfig{}
	if f.Password != "" {
		cfg.PasswordCallback = func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if string(pw) == f.Password {
				return nil, nil
			}
			return nil, io.EOF
		}
	}
	if f.Auth != nil {
		cfg.PublicKeyCallback = func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if string(k.Marshal()) == string(f.Auth.Marshal()) {
				return nil, nil
			}
			return nil, io.EOF
		}
	}
	cfg.AddHostKey(f.HostKey)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.Addr = l.Addr().String()
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c, cfg)
		}
	}()
	return f
}

func (f *fakeSSH) Commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...)
}

func (f *fakeSSH) serve(c net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		c.Close()
		return
	}
	closed := make(chan struct{})
	go func() { _ = sc.Wait(); close(closed) }()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go f.session(ch, creqs, closed)
	}
}

func (f *fakeSSH) session(ch ssh.Channel, reqs <-chan *ssh.Request, closed <-chan struct{}) {
	defer ch.Close()
	for r := range reqs {
		switch r.Type {
		case "exec":
			var p struct{ Command string }
			_ = ssh.Unmarshal(r.Payload, &p)
			_ = r.Reply(true, nil)
			f.mu.Lock()
			f.cmds = append(f.cmds, p.Command)
			f.mu.Unlock()
			code := 0
			if f.Exec != nil {
				code = f.Exec(p.Command, ch, ch, ch.Stderr(), closed)
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(code)}))
			return
		case "subsystem":
			var p struct{ Name string }
			_ = ssh.Unmarshal(r.Payload, &p)
			if p.Name != "sftp" {
				_ = r.Reply(false, nil)
				continue
			}
			_ = r.Reply(true, nil)
			srv, err := sftp.NewServer(ch)
			if err == nil {
				_ = srv.Serve()
			}
			return
		default:
			_ = r.Reply(false, nil)
		}
	}
}

// knownHostsFor writes a known_hosts file that trusts key for addr.
func knownHostsFor(t *testing.T, addr string, key ssh.PublicKey) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	line := knownhosts.Line([]string{addr}, key) + "\n"
	if err := os.WriteFile(p, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
