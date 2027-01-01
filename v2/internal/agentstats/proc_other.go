//go:build !linux && !windows

package agentstats

// Process is not measured on this system; the values are 0.
func Process() (rss int64, handles int) { return 0, 0 }
