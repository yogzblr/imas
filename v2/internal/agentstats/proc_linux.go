//go:build linux

package agentstats

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// Process returns this process's resident memory in bytes and its number of
// open file descriptors. A value that cannot be read is 0.
func Process() (rss int64, handles int) {
	if f, err := os.Open("/proc/self/status"); err == nil {
		defer f.Close()
		for sc := bufio.NewScanner(f); sc.Scan(); {
			if v, ok := strings.CutPrefix(sc.Text(), "VmRSS:"); ok {
				fields := strings.Fields(v)
				if len(fields) > 0 {
					kb, _ := strconv.ParseInt(fields[0], 10, 64)
					rss = kb * 1024
				}
			}
		}
	}
	if ents, err := os.ReadDir("/proc/self/fd"); err == nil {
		handles = len(ents)
	}
	return rss, handles
}
