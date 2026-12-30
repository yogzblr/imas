package sqlx

import (
	"strings"
	"testing"
)

// A MySQL server must not be allowed to ask for files on this host.
func TestAllowAllFilesIsRefused(t *testing.T) {
	for _, dsn := range []string{
		"u:p@tcp(127.0.0.1:3306)/db?allowAllFiles=true",
		"u:p@tcp(127.0.0.1:3306)/db?timeout=5s&allowAllFiles=1",
		"u:p@tcp(127.0.0.1:3306)/db?allowAllFiles=TRUE",
	} {
		if _, err := validateDSN(MySQL, dsn); err == nil || !strings.Contains(err.Error(), "allowAllFiles") {
			t.Errorf("%s: %v", dsn, err)
		}
	}
	for _, dsn := range []string{"u:p@tcp(127.0.0.1:3306)/db", "u:p@tcp(127.0.0.1:3306)/db?allowAllFiles=false"} {
		if _, err := validateDSN(MySQL, dsn); err != nil {
			t.Errorf("%s: %v", dsn, err)
		}
	}
}
