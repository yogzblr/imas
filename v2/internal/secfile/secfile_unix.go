//go:build !windows

package secfile

import (
	"fmt"
	"os"
)

func checkFile(path string, secret bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	switch perm := info.Mode().Perm(); {
	case secret && perm&0o077 != 0:
		return fmt.Errorf("%s holds private keys: set its mode to 0600", path)
	case perm&0o022 != 0:
		return fmt.Errorf("%s can be written by others: set its mode to 0644 or less", path)
	}
	return nil
}
