//go:build !windows

package main

// restrict is for Windows: elsewhere the file's mode 0600 already does it.
func restrict(string) error { return nil }
