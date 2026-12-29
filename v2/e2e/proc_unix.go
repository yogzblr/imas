//go:build !windows

package e2e

import (
	"bytes"
	"os"
	"strconv"
	"syscall"
)

// processRunning treats a zombie waiting to be reaped as gone.
func processRunning(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	return err != nil || !bytes.Contains(stat, []byte(") Z "))
}
