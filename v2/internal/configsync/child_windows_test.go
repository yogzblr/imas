//go:build windows

package configsync

import "syscall"

// A collector on Windows shares the test's console. Its own process group keeps
// a console control event, which Fluent Bit raises when it stops, from reaching
// the test binary.
func childAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}
