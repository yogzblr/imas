package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"time"

	"github.com/yogzblr/imas/v2/internal/configsync"
)

func init() {
	register("serve-sync", "-set set.json [-addr 127.0.0.1:8443] [-backend b.json] [-log requests.jsonl] [-ready-file f]", serveSyncCmd)
}

func serveSyncCmd(args []string, stdout io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return serveSync(ctx, args, stdout)
}

// serveSync is a local mTLS server for POST /v1/agent/sync. It serves the
// response in -set (read again on every request, so a test can swap it) and
// answers 204 to an agent that already has its hash. It takes the agent's
// identity from the client certificate's URI SAN, as the real server does.
func serveSync(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("serve-sync", flag.ContinueOnError)
	keys := fs.String("backend", "backend.json", "backend keys")
	setFile := fs.String("set", "set.json", "response body written by 'jobctl config'")
	addr := fs.String("addr", "127.0.0.1:8443", "listen address; port 0 picks one")
	cert := fs.String("cert", "", "server certificate (default: server.crt beside the backend file)")
	key := fs.String("key", "", "server key (default: server.key beside the backend file)")
	logFile := fs.String("log", "", "append each request as a JSON line to this file")
	ready := fs.String("ready-file", "", "write the listen address here once listening")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	b, err := loadBackend(*keys)
	if err != nil {
		return err
	}
	base := filepath.Dir(*keys)
	if *cert == "" {
		*cert = filepath.Join(base, "server.crt")
	}
	if *key == "" {
		*key = filepath.Join(base, "server.key")
	}
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b.CACert) {
		return errors.New("serve-sync: the backend file holds no CA certificate")
	}
	wantURI := fmt.Sprintf("spiffe://%s/t/%s/g/%s/e/%s", b.TrustDomain, b.Tenant, b.Group, b.AgentID)

	var mu sync.Mutex
	var logOut *os.File
	if *logFile != "" {
		if logOut, err = os.OpenFile(*logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err != nil {
			return err
		}
		defer logOut.Close()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/agent/sync", func(w http.ResponseWriter, r *http.Request) {
		var uri string
		for _, u := range r.TLS.PeerCertificates[0].URIs {
			uri = u.String()
		}
		if uri != wantURI {
			http.Error(w, "unknown agent", http.StatusForbidden)
			return
		}
		var req configsync.Request
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if err := dec.Decode(&req); err != nil || req.AgentID != b.AgentID {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if logOut != nil {
			line, _ := json.Marshal(map[string]any{"time": time.Now().UTC().Format(time.RFC3339), "request": req})
			logOut.Write(append(line, '\n'))
		}
		data, err := os.ReadFile(*setFile)
		var resp configsync.Response
		if err == nil {
			err = json.Unmarshal(data, &resp)
		}
		if err != nil {
			http.Error(w, "no set", http.StatusInternalServerError)
			return
		}
		if resp.Hash == req.Hash {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
	})

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		},
	}
	fmt.Fprintf(stdout, "listening on %s\n", ln.Addr())
	if *ready != "" {
		if err := os.WriteFile(*ready, []byte(ln.Addr().String()), 0o600); err != nil {
			return err
		}
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
