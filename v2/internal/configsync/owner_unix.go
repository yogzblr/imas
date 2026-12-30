//go:build !windows

package configsync

import (
	"os"
	"syscall"
)

// keepOwner gives path the owner of like, where the agent may.
func keepOwner(path string, like os.FileInfo) {
	if like == nil {
		return
	}
	if st, ok := like.Sys().(*syscall.Stat_t); ok {
		_ = os.Lchown(path, int(st.Uid), int(st.Gid))
	}
}
