//go:build windows

package configsync

import "syscall"

// A collector on Windows shares the test's console. Its own process group keeps
// a console control event, which Fluent Bit raises when it stops, from reaching
// the test binary.
func childAttr() *syscall.SysProcAttr {
	// A console of its own (no window), so that an event sent to "every process
	// on the console" does not include the test.
	const createNoWindow = 0x08000000
	return &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | createNoWindow}
}
