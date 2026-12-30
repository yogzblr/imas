//go:build !windows

package localact

import "syscall"

func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	if err != nil {
		return err == syscall.EPERM
	}
	// A zombie still answers; read its state.
	return !isZombie(pid)
}
