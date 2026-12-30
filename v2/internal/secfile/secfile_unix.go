//go:build !windows

package secfile

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// ours reports whether the owner is root or the account this process runs as.
func ours(info fs.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: its owner cannot be read", info.Name())
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("owned by uid %d, not by root or the account this runs as", st.Uid)
	}
	return nil
}

func checkFile(path string, secret bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if err := ours(info); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	switch perm := info.Mode().Perm(); {
	case secret && perm&0o077 != 0:
		return fmt.Errorf("%s holds private keys: set its mode to 0600", path)
	case perm&0o022 != 0:
		return fmt.Errorf("%s can be written by others: set its mode to 0644 or less", path)
	}
	return nil
}

// checkDir accepts a folder only its owner can write, or one with the sticky
// bit, in which others cannot rename or remove what is not theirs. A link on
// the way must itself be ours.
func checkDir(path string, _ bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		if err := ours(info); err != nil {
			return fmt.Errorf("the link %s: %w", path, err)
		}
		if info, err = os.Stat(path); err != nil {
			return err
		}
	}
	if err := ours(info); err != nil {
		return fmt.Errorf("the folder %s: %w", path, err)
	}
	if info.Mode().Perm()&0o022 != 0 && info.Mode()&fs.ModeSticky == 0 {
		return fmt.Errorf("the folder %s can be written by others: remove group and other write permission", path)
	}
	return nil
}
