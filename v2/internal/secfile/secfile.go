// Package secfile refuses configuration and key files that someone other than
// the machine's administrator, or the account the program runs as, could have
// written or, for files that hold keys, read.
//
// The file and every folder above it are checked, along the path as written and
// along the path its links lead to.
package secfile

import (
	"errors"
	"io/fs"
	"path/filepath"
)

// Private checks a file that holds a private key or other secret.
func Private(path string) error { return check(path, true) }

// Protected checks a file that may be read by anyone but decides what the
// program trusts, such as a CA certificate.
func Protected(path string) error { return check(path, false) }

func check(path string, secret bool) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err := checkParents(abs); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return err
	}
	if real != abs {
		if err := checkParents(real); err != nil {
			return err
		}
	}
	return checkFile(real, secret)
}

// checkParents checks every folder above abs, the nearest first. One that does
// not exist is passed over: its own parent decides who may create it.
func checkParents(abs string) error {
	direct := true
	for p := filepath.Dir(abs); ; p = filepath.Dir(p) {
		if err := checkDir(p, direct); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		direct = false
		if filepath.Dir(p) == p {
			return nil
		}
	}
}
