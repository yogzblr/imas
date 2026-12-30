// Package secfile refuses configuration and key files that someone other than
// the machine's administrator, or the account the program runs as, could have
// written or, for files that hold keys, read.
//
package secfile

// Private checks a file that holds a private key or other secret.
func Private(path string) error { return check(path, true) }

// Protected checks a file that may be read by anyone but decides what the
// program trusts, such as a CA certificate.
func Protected(path string) error { return check(path, false) }

func check(path string, secret bool) error {
	return checkFile(path, secret)
}
