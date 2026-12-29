//go:build !windows

package agent

import (
	"fmt"
	"os"
)

// checkPrivate refuses a file that group or others can touch.
func checkPrivate(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s holds private keys: set its mode to 0600", path)
	}
	return nil
}
