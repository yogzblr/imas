//go:build !windows

package configsync

import "syscall"

func childAttr() *syscall.SysProcAttr { return nil }
