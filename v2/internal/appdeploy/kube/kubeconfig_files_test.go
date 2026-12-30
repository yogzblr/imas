package kube

import (
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// A kubeconfig may not make the agent read a file of this host: with tokenFile,
// the file's text went to the server the same kubeconfig named.
func TestKubeconfigMayNotNameHostFiles(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "host-secret")
	if err := os.WriteFile(victim, []byte("HOST-ONLY-SECRET-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	ca := "certificate-authority-data: " + base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	kc := func(trust, user string) string {
		return "apiVersion: v1\nkind: Config\ncurrent-context: c\ncontexts: [{name: c, context: {cluster: c, user: u}}]\n" +
			"clusters: [{name: c, cluster: {server: '" + srv.URL + "', " + trust + "}}]\nusers: [{name: u, user: {" + user + "}}]\n"
	}
	file := "'" + filepath.ToSlash(victim) + "'"
	for field, cfg := range map[string]string{
		"tokenFile":             kc(ca, "tokenFile: "+file),
		"client-certificate":    kc(ca, "client-certificate: "+file),
		"client-key":            kc(ca, "client-key: "+file),
		"certificate-authority": kc("certificate-authority: "+file, "token: t"),
	} {
		t.Run(field, func(t *testing.T) {
			onDisk := filepath.Join(dir, field+".yaml")
			if err := os.WriteFile(onDisk, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			for form, value := range map[string]string{"inline": cfg, "path": onDisk} {
				c, err := realConnect(registry.Env{Mask: &secret.Masker{}}, value)
				if err == nil {
					_, _ = c.cs.CoreV1().Pods("default").List(t.Context(), metav1.ListOptions{})
					t.Errorf("%s: accepted", form)
				} else if !strings.Contains(err.Error(), field) || !strings.Contains(err.Error(), "not allowed") {
					t.Errorf("%s: err = %v", form, err)
				}
			}
		})
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 0 {
		t.Errorf("the server received %q", seen)
	}
}

// A new field in client-go must be looked at: if it names a file, it has to be
// refused in loadKubeconfig.
func TestKubeconfigFieldsAreKnown(t *testing.T) {
	for _, c := range []struct {
		of    any
		known string
	}{
		{clientcmdapi.Cluster{}, "LocationOfOrigin Server TLSServerName InsecureSkipTLSVerify CertificateAuthority CertificateAuthorityData ProxyURL DisableCompression Extensions"},
		{clientcmdapi.AuthInfo{}, "LocationOfOrigin ClientCertificate ClientCertificateData ClientKey ClientKeyData Token TokenFile Impersonate ImpersonateUID ImpersonateGroups ImpersonateUserExtra Username Password AuthProvider Exec Extensions"},
	} {
		typ := reflect.TypeOf(c.of)
		known := strings.Fields(c.known)
		for i := range typ.NumField() {
			if name := typ.Field(i).Name; !slices.Contains(known, name) {
				t.Errorf("%s has a new field %s", typ.Name(), name)
			}
		}
	}
}

func TestOutputCapCutsNoSecretInHalf(t *testing.T) {
	const value = "SUPERSECRET-0123456789"
	m := &secret.Masker{}
	m.Add(value)
	got := m.String(capOutput(m, strings.Repeat("x", maxOutput-10)+value))
	if strings.Contains(got, "SUPE") {
		t.Errorf("end of the output: %q", got[len(got)-40:])
	}
}
