//go:build !windows

package agent

// restrictRoot: on Unix the root is 0711, set by the caller; only the owner
// can list it.
func restrictRoot(string) error { return nil }
