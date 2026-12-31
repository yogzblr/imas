//go:build !windows

package gossx

// newHost is only called on Windows.
func newHost() host { return nil }
