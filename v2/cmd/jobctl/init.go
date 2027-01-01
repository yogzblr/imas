package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/yogzblr/imas/v2/internal/agent"
	"github.com/yogzblr/imas/v2/internal/settings"
)

func init() {
	register("init", "[-dir d] [-tenant t] [-group g] [-agent id] [-allow a,b]", initKeys)
}

// idPattern keeps ids usable as one segment of a certificate URI.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func initKeys(args []string, _ io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dir := fs.String("dir", ".", "where to write the files")
	tenant := fs.String("tenant", "acme", "tenant id")
	group := fs.String("group", "web", "group id")
	id := fs.String("agent", "a-test0001", "agent id")
	allow := fs.String("allow", "shell", "comma-separated allowlist: actions, appdeploy and appdeploy step actions")
	trust := fs.String("trust-domain", "imas.test", "SPIFFE trust domain")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	for _, v := range []string{*tenant, *group, *id, *trust} {
		if !idPattern.MatchString(v) || v == "." || v == ".." {
			return fmt.Errorf("%q is not a valid id", v)
		}
	}
	abs, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	path := func(name string) string { return filepath.Join(abs, name) }
	names := []string{"agent.json", "updater.json", "backend.json", "ca.crt", "agent.crt", "agent.key", "server.crt", "server.key"}
	for _, n := range names {
		if _, err := os.Lstat(path(n)); err == nil {
			return fmt.Errorf("%s already exists", path(n))
		}
	}

	var seeds [5][]byte // job, agent result, config, release, spare
	var pubs [5][]byte
	for i := range seeds {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		seeds[i], pubs[i] = priv.Seed(), pub
	}
	var x [3]*ecdh.PrivateKey // agent, result, updater
	for i := range x {
		if x[i], err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
			return err
		}
	}
	spiffe := &url.URL{Scheme: "spiffe", Host: *trust, Path: fmt.Sprintf("/t/%s/g/%s/e/%s", *tenant, *group, *id)}
	pki, err := testPKI(spiffe)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(abs, 0o700); err != nil {
		return err
	}
	// The agent refuses keys in a folder that others can write to.
	if err := restrictDir(abs); err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		"ca.crt": pki.caCert, "agent.crt": pki.agentCert, "agent.key": pki.agentKey,
		"server.crt": pki.serverCert, "server.key": pki.serverKey,
	} {
		if err := writeNew(path(name), data); err != nil {
			return err
		}
	}
	agentBin := "agent"
	if runtime.GOOS == "windows" {
		agentBin = "agent.exe"
	}
	stateDir := path("state")
	lockFile, healthFile := filepath.Join(stateDir, "agent.lock"), filepath.Join(stateDir, "health.json")
	if err := writeJSON(path("agent.json"), agent.Config{
		Tenant: *tenant, Group: *group, AgentID: *id,
		JobKeys:        map[string][]byte{jobKeyID: pubs[0]},
		EncKeys:        map[string][]byte{encKeyID: x[0].Bytes()},
		SignSeed:       seeds[1],
		AllowedActions: strings.Split(*allow, ","),
		StateDir:       stateDir,
		LockFile:       lockFile,
		HealthFile:     healthFile,
		Sync: &settings.Sync{
			URL: "https://127.0.0.1:8443", CAFile: path("ca.crt"),
			CertFile: path("agent.crt"), KeyFile: path("agent.key"),
			ConfigKeys: map[string][]byte{configKeyID: pubs[2]},
		},
	}); err != nil {
		return err
	}
	if err := writeJSON(path("updater.json"), settings.Updater{
		Tenant: *tenant, Group: *group, AgentID: *id, Ring: "test",
		ReleaseKeys: map[string][]byte{releaseKeyID: pubs[3]},
		EncKeys:     map[string][]byte{updaterEncKeyID: x[2].Bytes()},
		Repository:  path("repo"), AgentPath: filepath.Join(path("bin"), agentBin),
		AgentConfig: path("agent.json"), StateDir: path("updater-state"),
		LockFile: lockFile, HealthFile: healthFile, ServiceName: settings.DefaultServiceName,
	}); err != nil {
		return err
	}
	return writeJSON(path("backend.json"), backend{
		Tenant: *tenant, Group: *group, AgentID: *id, TrustDomain: *trust,
		SignSeed: seeds[0], AgentEncPub: x[0].PublicKey().Bytes(), AgentSignPub: pubs[1], ResultPrivate: x[1].Bytes(),
		ConfigSeed: seeds[2], ReleaseSeed: seeds[3], UpdaterEncPub: x[2].PublicKey().Bytes(),
		EnrolSeed: seeds[4], OfflineSeed: random(32),
		CACert: pki.caCert, CAKey: pki.caKey,
	})
}

type testCerts struct {
	caCert, caKey, agentCert, agentKey, serverCert, serverKey []byte
}

// testPKI makes a CA, a client certificate carrying the agent's identity and a
// server certificate for localhost.
func testPKI(spiffe *url.URL) (testCerts, error) {
	var out testCerts
	now := time.Now().Add(-time.Hour)
	issue := func(t, parent *x509.Certificate, signer crypto.Signer) (certPEM, keyPEM []byte, key crypto.Signer, err error) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, nil, err
		}
		if t.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126)); err != nil {
			return nil, nil, nil, err
		}
		t.NotBefore, t.NotAfter = now, now.AddDate(1, 0, 0)
		if parent == nil {
			parent, signer = t, k
		}
		der, err := x509.CreateCertificate(rand.Reader, t, parent, &k.PublicKey, signer)
		if err != nil {
			return nil, nil, nil, err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, nil, nil, err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), k, nil
	}
	ca := &x509.Certificate{
		Subject: pkix.Name{CommonName: "imas test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	var caKey crypto.Signer
	var err error
	if out.caCert, out.caKey, caKey, err = issue(ca, nil, nil); err != nil {
		return out, err
	}
	if out.agentCert, out.agentKey, _, err = issue(&x509.Certificate{
		Subject: pkix.Name{CommonName: "agent"}, URIs: []*url.URL{spiffe},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca, caKey); err != nil {
		return out, err
	}
	out.serverCert, out.serverKey, _, err = issue(&x509.Certificate{
		Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, caKey)
	return out, err
}
