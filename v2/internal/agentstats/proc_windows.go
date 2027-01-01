//go:build windows

package agentstats

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	psapi                  = windows.NewLazySystemDLL("psapi.dll")
	procGetProcessMemInfo  = psapi.NewProc("GetProcessMemoryInfo")
	kernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procGetProcessHandleCt = kernel32.NewProc("GetProcessHandleCount")
)

// processMemoryCounters is PROCESS_MEMORY_COUNTERS.
type processMemoryCounters struct {
	cb                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

// Process returns this process's working set in bytes and its number of open
// handles. A value that cannot be read is 0.
func Process() (rss int64, handles int) {
	self := windows.CurrentProcess()
	var m processMemoryCounters
	m.cb = uint32(unsafe.Sizeof(m))
	if r, _, _ := procGetProcessMemInfo.Call(uintptr(self), uintptr(unsafe.Pointer(&m)), uintptr(m.cb)); r != 0 {
		rss = int64(m.WorkingSetSize)
	}
	var n uint32
	if r, _, _ := procGetProcessHandleCt.Call(uintptr(self), uintptr(unsafe.Pointer(&n))); r != 0 {
		handles = int(n)
	}
	return rss, handles
}
