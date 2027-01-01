package configsync

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// The sync loop's log knows the proxy credentials.
func TestSyncLogMasksProxyCredentials(t *testing.T) {
	var buf bytes.Buffer
	old := logOut
	logOut = &buf
	defer func() { logOut = old }()
	cred := filepath.Join(t.TempDir(), "cred")
	if err := os.WriteFile(cred, []byte("bob:pw-Xy7-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t)
	e.cfg.Proxy = &settings.Proxy{URL: "http://proxy.test:3128", CredentialsFile: cred}
	s := e.syncer()
	s.logf("failed", "poll", errors.New(`Get "http://bob:pw-Xy7-secret@proxy.test:3128": refused; bob:pw-Xy7-secret`))
	if strings.Contains(buf.String(), "pw-Xy7-secret") || buf.Len() == 0 {
		t.Fatalf("log: %q", buf.String())
	}
}
